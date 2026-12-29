//! REQ: DNS-006, UPS-007 (ADR-328) — a reload never passes an answer from one upstream group to
//! another: not from the cache, not from a question on its way. Through the pipeline and the
//! reload's own router, with upstreams on 127.0.0.1.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use telltale_cache::{Cache, CachePolicy};
use telltale_config::Config;
use telltale_net::{QueryHandler, RequestMeta, Response, Transport};
use telltale_policy::ClientTable;
use telltale_proto::{EdnsOut, NameBuf, ResponseBuilder, build_query, parse_query, rcode, rtype};
use telltale_upstream::{Question, Router};
use tokio::net::UdpSocket;

use super::{Handler, Pipeline, Policy, Settings};

/// An upstream on 127.0.0.1 whose answer to every question is `192.0.2.<last>`, and how many it got.
async fn upstream(last: u8) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((len, from)) = sock.recv_from(&mut buf).await {
            count.fetch_add(1, Ordering::SeqCst);
            let question = parse_query(&buf[..len]).unwrap();
            let mut out = [0u8; 512];
            let mut reply = ResponseBuilder::new(&question, &mut out, rcode::NOERROR).unwrap();
            reply.answer_a(60, Ipv4Addr::new(192, 0, 2, last)).unwrap();
            let size = reply.finish(None).unwrap();
            let _ = sock.send_to(&out[..size], from).await;
        }
    });
    (addr, asked)
}

/// Devices use the group `default` (upstream `a`), those of `kids` the group `family` (upstream
/// `b`); `family_first`: in the order the UI's edit of `default` leaves them in.
fn config(a: SocketAddr, b: SocketAddr, family_first: bool) -> Config {
    let default = "[[upstream_group]]\nname = \"default\"\nmembers = [\"a\"]\n";
    let family = "[[upstream_group]]\nname = \"family\"\nmembers = [\"b\"]\n";
    let groups = if family_first {
        format!("{family}{default}")
    } else {
        format!("{default}{family}")
    };
    let toml = format!(
        "[[upstream]]\nname = \"a\"\nurl = \"udp://{a}\"\n\
         [[upstream]]\nname = \"b\"\nurl = \"udp://{b}\"\n{groups}\
         [[group]]\nname = \"kids\"\nnetworks = [\"10.0.0.2/32\"]\nupstreams = \"family\"\n"
    );
    telltale_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config
}

fn policy(cfg: &Config) -> Policy {
    Policy {
        clients: Arc::new(ClientTable::from_config(cfg)),
        ..Policy::open()
    }
}

fn pipeline(cfg: &Config) -> Arc<Pipeline> {
    Pipeline::new(
        Settings::default(),
        Arc::new(Cache::new(CachePolicy::default())),
        Arc::new(Router::from_config(cfg).unwrap()),
        policy(cfg),
    )
}

/// What a reload from `current` to `new` does to the pipeline.
fn reload(p: &Pipeline, current: &Config, new: &Config) {
    let same = current.upstream == new.upstream && current.upstream_group == new.upstream_group;
    let running = Arc::clone(&p.current().router);
    let router = crate::server::next_router(current, new, &running, same).unwrap();
    p.reload(router, policy(new));
}

fn query(name: &str) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let edns = Some(EdnsOut::new(1232));
    let len = build_query(&mut buf, 7, &n, rtype::A, 1, true, edns).unwrap();
    buf[..len].to_vec()
}

/// The last byte of the address the device `10.0.0.<device>` gets for `name`.
async fn ask(p: &Arc<Pipeline>, device: u8, name: &str) -> u8 {
    let meta = RequestMeta {
        peer: SocketAddr::from(([10, 0, 0, device], 1000)),
        local: None,
        transport: Transport::Udp,
        client_id: None,
    };
    let mut out = [0u8; 4096];
    let answer = match Handler(Arc::clone(p)).handle(&query(name), &meta, &mut out) {
        Response::Deferred(answer) => answer.await.expect("an answer"),
        Response::Ready(len) => out[..len].to_vec(),
        Response::Drop | Response::Close => panic!("no answer"),
    };
    address(&answer)
}

fn address(answer: &[u8]) -> u8 {
    answer
        .windows(4)
        .find(|w| w[..3] == [192, 0, 2])
        .expect("an address of the test's upstreams")[3]
}

const ADULT: u8 = 1;
const KID: u8 = 2;

/// Two groups that change places keep their own cached answers, and keep them cached.
#[tokio::test]
async fn ups_007_cached_answers_stay_with_their_group_when_groups_are_reordered() {
    let ((a, asked_a), (b, asked_b)) = (upstream(1).await, upstream(2).await);
    let (before, after) = (config(a, b, false), config(a, b, true));
    let p = pipeline(&before);
    assert_eq!(ask(&p, ADULT, "name.example").await, 1);
    assert_eq!(ask(&p, KID, "name.example").await, 2);

    reload(&p, &before, &after);
    assert_eq!(ask(&p, ADULT, "name.example").await, 1);
    assert_eq!(ask(&p, KID, "name.example").await, 2);
    let asked = (
        asked_a.load(Ordering::SeqCst),
        asked_b.load(Ordering::SeqCst),
    );
    assert_eq!(asked, (1, 1), "answered from the cache");

    // And back, with a name not asked before.
    reload(&p, &after, &before);
    assert_eq!(ask(&p, KID, "name.example").await, 2);
    assert_eq!(ask(&p, KID, "fresh.example").await, 2);
    assert_eq!(ask(&p, ADULT, "fresh.example").await, 1);
}

/// A group that asks another server from now on doesn't answer with what the old one said; the
/// other group's answers stay cached, and the old ones give their room back.
#[tokio::test]
async fn ups_007_a_group_with_other_servers_starts_with_an_empty_cache() {
    let ((a, asked_a), (b, _)) = (upstream(1).await, upstream(2).await);
    let (c, _) = upstream(3).await;
    let (before, after) = (config(a, b, false), config(a, c, false));
    let p = pipeline(&before);
    assert_eq!(ask(&p, ADULT, "name.example").await, 1);
    assert_eq!(ask(&p, KID, "name.example").await, 2);
    assert_eq!(p.cache.stats().entries, 2);

    reload(&p, &before, &after);
    assert_eq!(
        p.cache.stats().entries,
        1,
        "the old server's answer is gone"
    );
    assert_eq!(ask(&p, KID, "name.example").await, 3);
    assert_eq!(ask(&p, ADULT, "name.example").await, 1);
    assert_eq!(asked_a.load(Ordering::SeqCst), 1, "still cached");
}

/// A question that chose its group just before a reload goes to that group, and its answer is
/// never what the group now in its place, or with its name, answers with.
#[tokio::test]
async fn ups_007_a_question_on_its_way_across_a_reload_keeps_its_group() {
    let ((adults, _), (kids, _)) = (upstream(1).await, upstream(2).await);
    let (other, _) = upstream(3).await;
    for after in [config(adults, kids, true), config(adults, other, true)] {
        let before = config(adults, kids, false);
        let p = pipeline(&before);
        let req = query("name.example");
        let (key, view) = {
            let question = parse_query(&req).unwrap();
            let st = p.current();
            let sel = st
                .router
                .select(&Question::from_query(&question), &["kids"])
                .unwrap();
            (p.key(&question, sel.view), sel.view)
        };
        reload(&p, &before, &after);
        let permit = Arc::clone(&p.inflight).try_acquire_owned().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (answer, _) = Arc::clone(&p)
            .resolve_shared(req, key, view, deadline, permit)
            .await
            .expect("the old group still answers");
        assert_eq!(address(&answer), 2);
        let now = if after == config(adults, other, true) {
            3
        } else {
            2
        };
        assert_eq!(ask(&p, KID, "name.example").await, now);
        assert_eq!(ask(&p, ADULT, "name.example").await, 1);
    }
}
