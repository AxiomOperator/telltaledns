//! REQ: NFR-001, OPS-001 (ADR-340) — one sort for the code that isn't on the query path.
//!
//! The standard library's sort is compiled again for every element type and every closure: about 6 KB each time, and the
//! program had more than 200 of them, most for a list of a page or a report. Here only a small loop is compiled for each. The
//! sort itself is one function, on positions. The order is the one `sort_by` and `sort_by_key` give (stable), for one
//! `Vec` of positions more. Not for what runs per query, or for lists of millions.

use std::cmp::Ordering;

/// [`slice::sort_by`] and [`slice::sort_by_key`] with the sort itself shared by every type.
pub trait SharedSort<T> {
    /// Like [`slice::sort_by`].
    fn shared_sort_by(&mut self, compare: impl FnMut(&T, &T) -> Ordering);
    /// Like [`slice::sort_by_key`].
    fn shared_sort_by_key<K: Ord>(&mut self, key: impl FnMut(&T) -> K);
}

impl<T> SharedSort<T> for [T] {
    fn shared_sort_by(&mut self, mut compare: impl FnMut(&T, &T) -> Ordering) {
        if self.len() < 2 {
            return;
        }
        let mut from: Vec<usize> = (0..self.len()).collect();
        sort_positions(&mut from, &mut |a, b| compare(&self[a], &self[b]));
        // `from[i]` is where the element for place `i` is: each cycle is followed once.
        for start in 0..from.len() {
            let mut to = start;
            loop {
                let next = std::mem::replace(&mut from[to], to);
                if next == start || next == to {
                    break;
                }
                self.swap(to, next);
                to = next;
            }
        }
    }

    fn shared_sort_by_key<K: Ord>(&mut self, mut key: impl FnMut(&T) -> K) {
        self.shared_sort_by(|a, b| key(a).cmp(&key(b)));
    }
}

/// The one sort: stable, as the positions start in order.
#[inline(never)]
fn sort_positions(from: &mut [usize], compare: &mut dyn FnMut(usize, usize) -> Ordering) {
    from.sort_by(|a, b| compare(*a, *b));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers that look random and are the same in every run.
    fn numbers(n: usize, seed: u64) -> Vec<u64> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                x >> 33
            })
            .collect()
    }

    // REQ: NFR-001 (ADR-340) — the same order as the standard library's, equal elements included.
    #[test]
    fn nfr_001_the_shared_sort_gives_the_order_of_the_standard_one() {
        for n in [0, 1, 2, 3, 7, 20, 21, 64, 1000] {
            for seed in 1..40 {
                for range in [2, 10, 100_000] {
                    let list: Vec<(u64, String)> = numbers(n, seed)
                        .into_iter()
                        .enumerate()
                        .map(|(i, x)| (x % range, format!("{i}")))
                        .collect();
                    let (mut want, mut got) = (list.clone(), list.clone());
                    want.sort_by_key(|x| x.0);
                    got.shared_sort_by_key(|x| x.0);
                    assert_eq!(got, want, "{n} elements, seed {seed}, keys below {range}");
                    let (mut want, mut got) = (list.clone(), list);
                    want.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.len().cmp(&b.1.len())));
                    got.shared_sort_by(|a, b| b.0.cmp(&a.0).then(a.1.len().cmp(&b.1.len())));
                    assert_eq!(got, want, "{n} elements, seed {seed}, keys below {range}");
                }
            }
        }
    }
}
