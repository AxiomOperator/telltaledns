// REQ: OBS-008, OBS-035 — a live stream that comes back. A browser reconnects an `EventSource` whose connection was cut, but gives up for
// good when the server answers with an error (a restart behind a proxy: 502; too many streams: 429; a session that ended: 401). The page
// then showed its last rows as if they were live. This opens a new one after a wait that doubles from 2 to 30 seconds, and says which
// state it is in.
export type LiveState = 'connecting' | 'open' | 'retrying';

const FIRST_WAIT_MS = 2_000;
const MAX_WAIT_MS = 30_000;

/** Opens `url` and keeps it open. `on` has the handler of each event name, given the event's data. Returns what closes it. */
export function liveStream(url: string, on: Record<string, (data: string) => void>, state: (s: LiveState) => void): () => void {
  let es: EventSource | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let wait = FIRST_WAIT_MS;
  const open = () => {
    const now = new EventSource(url);
    es = now;
    for (const [name, handle] of Object.entries(on)) now.addEventListener(name, (m) => handle((m as MessageEvent<string>).data));
    now.onopen = () => {
      wait = FIRST_WAIT_MS;
      state('open');
    };
    now.onerror = () => {
      state('retrying');
      // Not closed: the browser is connecting again by itself.
      if (now.readyState !== EventSource.CLOSED || es !== now) return;
      timer = setTimeout(open, wait);
      wait = Math.min(wait * 2, MAX_WAIT_MS);
    };
  };
  state('connecting');
  open();
  return () => {
    clearTimeout(timer);
    es?.close();
    es = undefined;
  };
}
