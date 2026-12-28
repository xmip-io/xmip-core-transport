//! Whether a transport hands over a Message as it arrives, or takes it whole
//! first: what [`crate::Sending`] says of a send, of a receive.
//!
//! The runtime reads every arrival a chunk at a time ([`crate::Arrived`]). A
//! technology that reads its far end on as the runtime asks — a file, a byte
//! stream, a transfer read a block at a time — holds a piece of it, whatever
//! its size. One that has the whole Message before it hands it over — a
//! datagram, a queue's message, a request read before it is answered, a
//! signature checked over all of it — holds all of it. A node refuses to
//! start such a Location where it takes large Messages
//! (`xmip-core-runtime`'s `startup::large`), so none is found by the memory
//! it holds.
//!
//! **Every transport says which, and why** ([`crate::Transport::taking`]):
//! there is no default that guesses.

/// How a transport takes a Message, and the reason in words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Taking {
    /// Read from the far end as the runtime asks: the receive holds a piece
    /// of the Message at a time.
    Streamed(&'static str),
    /// Taken whole before or as its first byte is read: the receive holds
    /// the whole Message.
    Whole(&'static str),
}

impl Taking {
    /// Why the receive holds the whole Message, in words an operator reads;
    /// `None` where it holds a piece at a time.
    #[must_use]
    pub const fn whole(self) -> Option<&'static str> {
        match self {
            Self::Whole(because) => Some(because),
            Self::Streamed(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taking_says_why_the_whole_message_is_held_and_nothing_where_it_is_not() {
        let read = Taking::Streamed("the file is read as the runtime asks");
        let queued = Taking::Whole("the queue hands a message over whole");
        assert_eq!(read.whole(), None);
        assert_eq!(queued.whole(), Some("the queue hands a message over whole"));
    }
}
