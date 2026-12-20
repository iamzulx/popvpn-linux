//! Process-level guards: async-signal-safe SIGINT/SIGTERM flag + generic RAII exit guard.
//!
//! Rust's default SIGINT handler terminates the process without unwinding, skipping
//! `Drop` impls (DnsGuard / KillSwitchGuard) and leaving host state (nftables table inet
//! popvpn policy drop, rewritten /etc/resolv.conf) behind. Installing a tiny handler that
//! only sets an AtomicBool lets the connect loop unwind through the normal cleanup path.

use std::sync::atomic::{AtomicBool, Ordering};

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

/// Install SIGINT + SIGTERM handlers (idempotent, async-signal-safe stores only).
pub fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, on_signal as usize as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as usize as libc::sighandler_t);
    }
}

/// True once SIGINT/SIGTERM was delivered.
pub fn signal_received() -> bool {
    SIGNAL_STOP.load(Ordering::SeqCst)
}

pub fn reset_signal_flag() {
    SIGNAL_STOP.store(false, Ordering::SeqCst);
}

/// Generic RAII guard: runs the closure once on Drop unless disarmed.
pub struct ExitGuard<F: FnOnce()> {
    f: Option<F>,
}

impl<F: FnOnce()> ExitGuard<F> {
    pub fn new(f: F) -> Self {
        Self { f: Some(f) }
    }
    pub fn disarm(&mut self) {
        self.f = None;
    }
}

impl<F: FnOnce()> Drop for ExitGuard<F> {
    fn drop(&mut self) {
        if let Some(f) = self.f.take() {
            f();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Cleanup runs in reverse declaration order: declare kill switch first, DNS second,
    /// so DNS is restored before the nft table is removed (matches cmd_connect layout).
    #[test]
    fn guard_drop_order_is_dns_then_killswitch() {
        let log: Rc<RefCell<Vec<&'static str>>> = Rc::new(RefCell::new(Vec::new()));
        {
            let l1 = log.clone();
            let _ks_guard = ExitGuard::new(move || l1.borrow_mut().push("killswitch restore"));
            let l2 = log.clone();
            let _dns_guard = ExitGuard::new(move || l2.borrow_mut().push("dns restore"));
            assert!(log.borrow().is_empty());
        }
        assert_eq!(&*log.borrow(), &["dns restore", "killswitch restore"]);
    }

    #[test]
    fn exit_guard_runs_on_early_return_and_can_disarm() {
        let log: Rc<RefCell<Vec<&'static str>>> = Rc::new(RefCell::new(Vec::new()));
        fn early(log: &Rc<RefCell<Vec<&'static str>>>) -> Result<(), &'static str> {
            let l = log.clone();
            let _g = ExitGuard::new(move || l.borrow_mut().push("cleanup"));
            Err("boom")?;
            Ok(())
        }
        assert!(early(&log).is_err());
        assert_eq!(&*log.borrow(), &["cleanup"]);
        log.borrow_mut().clear();
        {
            let l = log.clone();
            let mut g = ExitGuard::new(move || l.borrow_mut().push("cleanup"));
            g.disarm();
        }
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn signal_flag_roundtrip() {
        reset_signal_flag();
        assert!(!signal_received());
        SIGNAL_STOP.store(true, Ordering::SeqCst);
        assert!(signal_received());
        reset_signal_flag();
    }
}
