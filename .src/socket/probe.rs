//! A loopback worker opens many short-lived TCP listeners. Asking for port zero
//! each time can use the whole ephemeral range while old connections are still
//! in `TIME_WAIT`. Offer the last kernel-assigned port to the next listener on
//! this worker. The OS still decides whether it is safe to bind.
//!
//! Only the port number survives. Each exchange gets a new accept queue and
//! connection. No listener is kept open between rounds.

use std::cell::Cell;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, TcpListener};

thread_local! {
    static OPENING: Cell<bool> = const { Cell::new(false) };
    static PORT: Cell<u16> = const { Cell::new(0) };
}

struct Restore(bool);

impl Drop for Restore {
    fn drop(&mut self) {
        OPENING.set(self.0);
    }
}

/// Limit reuse to the first ephemeral loopback listener of a simulated peer.
/// Restore the caller's scope even if a protocol panics during setup.
pub(crate) fn far_end<T>(open: impl FnOnce() -> T) -> T {
    let _restore = Restore(OPENING.replace(true));
    open()
}

pub(super) fn bind(address: &str) -> io::Result<TcpListener> {
    if address != "127.0.0.1:0" || !OPENING.replace(false) {
        return TcpListener::bind(address);
    }

    let port = PORT.get();
    if port != 0 {
        match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Err(error) if unavailable(&error) => PORT.set(0),
            result => return result,
        }
    }

    let listener = TcpListener::bind(address)?;
    PORT.set(listener.local_addr()?.port());
    Ok(listener)
}

fn unavailable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::AddrInUse | ErrorKind::PermissionDenied
    )
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::{OPENING, PORT, far_end};
    use crate::socket::bind_tcp;

    const AUTO: &str = "127.0.0.1:0";

    fn open() -> (TcpListener, String) {
        far_end(|| bind_tcp(AUTO)).expect("loopback listener")
    }

    #[test]
    fn consecutive_probes_can_rebind_the_same_port() {
        let (first, address) = open();
        drop(first);
        let (_next, again) = open();
        assert_eq!(again, address);
    }

    #[test]
    fn a_busy_port_gets_a_new_listener_and_explicit_addresses_stay_exact() {
        let (_first, address) = open();
        let (_second, another) = open();
        assert_ne!(another, address);
        assert!(far_end(|| bind_tcp(&address)).is_err());
    }

    #[test]
    fn only_the_first_automatic_listener_belongs_to_the_probe() {
        let (_first, _second) = far_end(|| {
            let first = bind_tcp(AUTO).expect("primary");
            let port = PORT.get();
            let second = bind_tcp(AUTO).expect("secondary");
            assert_eq!(PORT.get(), port);
            (first, second)
        });
        let saved = PORT.get();
        let _regular = bind_tcp(AUTO).expect("ordinary listener");
        assert_eq!(PORT.get(), saved);
    }

    #[test]
    fn a_failed_setup_restores_the_callers_scope() {
        let failed = std::panic::catch_unwind(|| far_end(|| panic!("protocol setup")));
        assert!(failed.is_err());
        assert!(!OPENING.get());
    }

    #[test]
    fn workers_keep_separate_port_hints() {
        let (_first, _) = open();
        let saved = PORT.get();
        std::thread::spawn(|| {
            assert_eq!(PORT.get(), 0);
            open()
        })
        .join()
        .expect("worker");
        assert_eq!(PORT.get(), saved);
    }
}
