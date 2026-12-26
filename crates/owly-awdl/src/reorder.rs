//! The receive side of a Block Ack session (AWDL-15): puts frames back in
//! the order they were sent. A peer sends the frames of an A-MPDU that got
//! lost again after the ones behind them, and TCP takes the disorder for
//! loss.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::Time;

/// Sequence numbers count modulo this.
const MODULO: u16 = 4096;
/// The largest window a session has.
pub(crate) const MAX_WINDOW: u16 = 64;
/// How long frames wait for a missing one. In recordings of an iPhone 99 %
/// came again within 17 ms, the others in a later slot or never.
const WAIT_US: u64 = 50_000;

/// How far `seq` is ahead of `from`.
const fn ahead(seq: u16, from: u16) -> u16 {
    seq.wrapping_sub(from) % MODULO
}

struct Held<T> {
    at: Time,
    frame: T,
}

/// The frames of one session that wait for an earlier one. Nothing is ever
/// dropped: what comes too late is handed on as it comes.
pub(crate) struct Reorder<T> {
    /// The first sequence number that hasn't been handed on or given up.
    next: u16,
    window: u16,
    /// By sequence number, at most `window` of them.
    held: BTreeMap<u16, Held<T>>,
}

impl<T> Reorder<T> {
    /// A session whose first frame has the sequence number `start`.
    pub(crate) fn new(start: u16, window: u16) -> Reorder<T> {
        Reorder {
            next: start % MODULO,
            window: window.clamp(1, MAX_WINDOW),
            held: BTreeMap::new(),
        }
    }

    /// Takes a frame and adds those whose turn it is to `out`. `true` if the
    /// frame has to wait.
    pub(crate) fn insert(&mut self, now: Time, seq: u16, frame: T, out: &mut Vec<T>) -> bool {
        self.expire(now, out);
        let seq = seq % MODULO;
        let d = ahead(seq, self.next);
        if d >= MODULO / 2 {
            // Behind the window: late, or a session we missed the end of.
            out.push(frame);
            return false;
        }
        if d >= self.window {
            // The sender has given up on what falls out of the window.
            self.advance(ahead(seq, self.window - 1), out);
        }
        // Sent again although we had it: the first copy stays.
        self.held.entry(seq).or_insert(Held { at: now, frame });
        self.run(out);
        self.held.contains_key(&seq)
    }

    /// Gives up on missing frames that others have waited too long for.
    pub(crate) fn expire(&mut self, now: Time, out: &mut Vec<T>) {
        while self.deadline().is_some_and(|t| t <= now) {
            if let Some(first) = self.first() {
                self.advance(first, out);
                self.run(out);
            }
        }
    }

    /// When [`Reorder::expire`] has something to do.
    pub(crate) fn deadline(&self) -> Option<Time> {
        self.held.values().map(|h| h.at.plus(WAIT_US)).min()
    }

    /// Ends the session and hands on what waits.
    pub(crate) fn flush(mut self, out: &mut Vec<T>) {
        while let Some(first) = self.first() {
            self.advance(first, out);
            self.run(out);
        }
    }

    /// The held frame that was sent first.
    fn first(&self) -> Option<u16> {
        self.held
            .keys()
            .copied()
            .min_by_key(|s| ahead(*s, self.next))
    }

    /// Hands on the frames up to the next missing one.
    fn run(&mut self, out: &mut Vec<T>) {
        while let Some(h) = self.held.remove(&self.next) {
            out.push(h.frame);
            self.next = (self.next + 1) % MODULO;
        }
    }

    /// Moves the window's start to `to`, handing on the frames before it.
    fn advance(&mut self, to: u16, out: &mut Vec<T>) {
        let distance = ahead(to, self.next);
        while let Some(first) = self.first() {
            if ahead(first, self.next) >= distance {
                break;
            }
            if let Some(h) = self.held.remove(&first) {
                out.push(h.frame);
            }
        }
        self.next = to;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const T: Time = Time(1_000_000);

    fn feed(r: &mut Reorder<u16>, now: Time, seqs: &[u16]) -> Vec<u16> {
        let mut out = Vec::new();
        for s in seqs {
            r.insert(now, *s, *s, &mut out);
        }
        out
    }

    // spec: AWDL-15
    #[test]
    fn a_frame_sent_again_goes_back_to_its_place() {
        let mut r = Reorder::new(4094, 64);
        assert_eq!(feed(&mut r, T, &[4094, 0, 1]), [4094]);
        assert_eq!(r.deadline(), Some(T.plus(WAIT_US)));
        assert_eq!(feed(&mut r, T, &[4095, 2]), [4095, 0, 1, 2]);
        assert_eq!(r.deadline(), None);
    }

    // spec: AWDL-15
    #[test]
    fn a_missing_frame_is_given_up_after_a_while() {
        let mut r = Reorder::new(10, 64);
        assert_eq!(feed(&mut r, T, &[11, 12]), []);
        assert_eq!(feed(&mut r, T.plus(20_000), &[14]), []);
        let mut out = Vec::new();
        r.expire(T.plus(WAIT_US - 1), &mut out);
        assert!(out.is_empty());
        r.expire(T.plus(WAIT_US), &mut out);
        assert_eq!(out, [11, 12]);
        // 13 has its own time, and 10 still gets through.
        assert_eq!(r.deadline(), Some(T.plus(20_000 + WAIT_US)));
        assert_eq!(feed(&mut r, T.plus(WAIT_US), &[10, 13]), [10, 13, 14]);
    }

    // spec: AWDL-15
    #[test]
    fn the_window_moves_with_the_newest_frame() {
        let mut r = Reorder::new(0, 4);
        assert_eq!(feed(&mut r, T, &[1, 3]), []);
        // 0 and 2 are out of the window 3 to 6.
        assert_eq!(feed(&mut r, T, &[6]), [1, 3]);
        assert_eq!(feed(&mut r, T, &[4, 5]), [4, 5, 6]);
        // A jump past everything held.
        assert_eq!(feed(&mut r, T, &[8, 1000]), [8]);
        assert_eq!(feed(&mut r, T, &[997, 998, 999]), [997, 998, 999, 1000]);
    }

    #[test]
    fn copies_and_an_unknown_session_lose_nothing() {
        let mut r = Reorder::new(5, 64);
        assert_eq!(feed(&mut r, T, &[6, 6, 5]), [5, 6]);
        // The sender started over without telling us.
        assert_eq!(feed(&mut r, T, &[3000, 3001]), [3000, 3001]);
        let mut out = vec![];
        let mut r = Reorder::new(4095, 64);
        feed(&mut r, T, &[1, 0]);
        r.flush(&mut out);
        assert_eq!(out, [0, 1]);
    }
}
