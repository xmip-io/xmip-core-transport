//! A subscription a pool keeps, and what a receive takes from it: what has
//! come, handed on at once, and a wait only where nothing has.
//!
//! A receive that has a message never waits for the next: the one after is
//! the next receive's, however long it takes. A receive that has none waits
//! for the first, for the session's timeout where the Location sets one and
//! as long as it takes where it sets none, and a node's stop ends that wait
//! ([`Pool::stop_waiting`]).

use std::borrow::Borrow;
use std::sync::atomic::{AtomicBool, Ordering};

use net::reads::{Cuts, Reads};

use crate::error::Result;
use crate::pool::{Pool, Pooled};

/// A session a far end delivers on of its own accord.
pub trait Subscribed: Pooled {
    /// Whether another delivery has come, or the session has ended, so that
    /// asking for the next waits for nothing. Looked for without waiting
    /// ([`crate::connected::come`]); what else the far end said is dealt
    /// with here, so it is never taken for a delivery.
    fn more(&mut self) -> bool;

    /// The reads this session makes, for a stop to end the one that waits
    /// ([`crate::connected::reads`]).
    ///
    /// # Errors
    /// Where the system gives no second handle to the socket.
    fn reads(&self) -> Result<Reads>;
}

/// The waits of a pool's receives, ended for good as the node stops.
#[derive(Debug, Default)]
pub(crate) struct Waits {
    ended: AtomicBool,
    cuts: Cuts,
}

impl<S: Subscribed, K: Ord> Pool<S, K> {
    /// What the subscription kept for `key` has delivered, at most `most`,
    /// `next` asked for one delivery after another on it; where none has
    /// come, the first that does, and what came with it. What is over `most`
    /// waits at the far end or in the socket for the next receive.
    ///
    /// Nothing within the session's timeout is quiet, not a failure: the
    /// session is kept, subscribed. A failure after something arrived hands
    /// over what did, the session let go by [`Pooled::usable`] as it is put
    /// back. Once [`Pool::stop_waiting`] was called, what has come is still
    /// handed over, and nothing is waited for and no session opened.
    ///
    /// # Errors
    /// Where no session could be opened, or `next` failed on a new one
    /// before anything arrived and it cannot carry another exchange, or
    /// failed for good.
    pub fn delivered<Q, T>(
        &self,
        key: &Q,
        open: impl FnOnce() -> Result<S>,
        most: usize,
        mut next: impl FnMut(&mut S) -> Result<Option<T>>,
    ) -> Result<Vec<T>>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        let waits = self.waits();
        let mut deliver = |session: &mut S| waits.delivered(session, most, &mut next);
        if !waits.ended.load(Ordering::SeqCst) {
            return self.exchange(key, open, deliver);
        }
        self.take(key).map_or_else(
            || Ok(Vec::new()),
            |session| self.run(key, session, &mut deliver),
        )
    }

    /// End the wait of a receive under way, and of every one after: the
    /// node stops.
    pub fn stop_waiting(&self) {
        let waits = self.waits();
        waits.ended.store(true, Ordering::SeqCst);
        waits.cuts.end();
    }
}

impl Waits {
    fn delivered<S: Subscribed, T>(
        &self,
        session: &mut S,
        most: usize,
        next: &mut impl FnMut(&mut S) -> Result<Option<T>>,
    ) -> Result<Vec<T>> {
        let mut arrived = Vec::new();
        while arrived.len() < most {
            let one = if session.more() {
                next(session)
            } else if !arrived.is_empty() {
                break;
            } else if let Some(one) = self.first(session, next)? {
                one
            } else {
                break;
            };
            match one {
                Ok(Some(one)) => arrived.push(one),
                Ok(None) => break,
                Err(error) if error.retryable && (!arrived.is_empty() || session.usable()) => {
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(arrived)
    }

    /// The first delivery, waited for: nothing where a stop ended the wait.
    fn first<S: Subscribed, T>(
        &self,
        session: &mut S,
        next: &mut impl FnMut(&mut S) -> Result<Option<T>>,
    ) -> Result<Option<Result<Option<T>>>> {
        let reads = session.reads()?;
        self.cuts.take(&reads);
        let came = reads.waited(|| next(session));
        Ok(came.filter(|one| matches!(one, Ok(Some(_))) || !reads.ended()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::TransportError;
    use std::sync::{Arc, Mutex, mpsc};
    use xcore::lock::Locked;

    /// Delivers what it holds, then waits out its timeout; open or not.
    struct Holding(Vec<u8>, bool);
    impl Pooled for Holding {
        fn usable(&mut self) -> bool {
            self.1
        }
    }
    impl Subscribed for Holding {
        fn more(&mut self) -> bool {
            !self.0.is_empty()
        }
        fn reads(&self) -> Result<Reads> {
            Ok(Reads::woken_by(|| ()))
        }
    }

    fn next(session: &mut Holding) -> Result<Option<u8>> {
        let timed_out = || TransportError::retryable("timed out");
        session.0.pop().map(Some).ok_or_else(timed_out)
    }

    #[test]
    fn a_quiet_subscription_is_kept_and_a_broken_one_is_not() {
        let pool: Pool<Holding, u8> = Pool::new();
        for came in [&[1, 2][..], &[], &[]] {
            let open = || Ok(Holding(vec![2, 1], true));
            let taken = pool.delivered(&1, open, usize::MAX, next).expect("quiet");
            assert_eq!(taken, came);
        }
        assert_eq!(pool.opened(), 1, "a quiet subscription is kept");
        let waits = Waits::default();
        // Closed after one delivery: that one is handed over, not lost.
        let mut closing = Holding(vec![7], false);
        let one = waits.delivered(&mut closing, usize::MAX, &mut next);
        assert_eq!(one.expect("one"), [7]);
        // Closed before any: a failure, so the pool opens a new one.
        let broken = waits.delivered(&mut Holding(Vec::new(), false), 9, &mut next);
        assert!(broken.expect_err("broken").retryable);
        let mut closed = |_: &mut Holding| Ok(None::<u8>);
        let ended = waits.delivered(&mut Holding(Vec::new(), false), 9, &mut closed);
        assert_eq!(ended.expect("the far end closed"), [] as [u8; 0]);
        // No more than asked: the rest wait for the next receive.
        let mut holding = Holding(vec![3, 2, 1], true);
        let two = waits.delivered(&mut holding, 2, &mut next);
        assert_eq!(two.expect("two"), [1, 2]);
        let rest = waits.delivered(&mut holding, 2, &mut next);
        assert_eq!(rest.expect("the rest"), [3]);
    }

    #[test]
    fn a_lone_delivery_is_handed_on_without_asking_for_the_next() {
        let pool: Pool<Holding, u8> = Pool::new();
        let mut asked = 0;
        let lone = pool.delivered(
            &1,
            || Ok(Holding(Vec::new(), true)),
            100,
            |_| {
                asked += 1;
                Ok(Some(7))
            },
        );
        assert_eq!((lone.expect("the first"), asked), (vec![7], 1));
    }

    /// Waits until something wakes it, as a read with no timeout does.
    struct Silent(Arc<Mutex<mpsc::Sender<()>>>, mpsc::Receiver<()>);
    impl Pooled for Silent {}
    impl Subscribed for Silent {
        fn more(&mut self) -> bool {
            false
        }
        fn reads(&self) -> Result<Reads> {
            let wakes = Arc::clone(&self.0);
            Ok(Reads::woken_by(move || {
                wakes.locked().send(()).expect("woken");
            }))
        }
    }

    #[test]
    fn a_stop_ends_the_wait_and_none_is_begun_after() {
        let pool: Pool<Silent, u8> = Pool::new();
        let (waits, waiting) = mpsc::channel();
        let receiving = pool.clone();
        let open = || {
            let (wakes, woken) = mpsc::channel();
            Ok(Silent(Arc::new(Mutex::new(wakes)), woken))
        };
        let receive = std::thread::spawn(move || {
            receiving.delivered(&1, open, 9, |session| {
                waits.send(()).expect("the test listens");
                session.1.recv().expect("woken");
                Ok(None::<u8>)
            })
        });
        waiting.recv().expect("a receive waits");
        pool.stop_waiting();
        let ended = receive.join().expect("the receive").expect("ended");
        assert_eq!(ended, [] as [u8; 0]);
        let never = |_: &mut Silent| -> Result<Option<u8>> { panic!("nothing is waited for") };
        assert_eq!(
            pool.delivered(&1, open, 9, never).expect("kept"),
            [] as [u8; 0]
        );
        assert_eq!(
            pool.delivered(&2, open, 9, never).expect("none"),
            [] as [u8; 0]
        );
        assert_eq!(pool.opened(), 1);
    }
}
