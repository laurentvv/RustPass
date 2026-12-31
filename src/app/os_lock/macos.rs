//! Native observers queue lock requests and request repaints. The UI owns the vaults and
//! applies the user's independent session and sleep settings before browser IPC.
use super::{Arc, OsLockEvent, mpsc};
use objc2::{AnyThread, DefinedClass, define_class, msg_send, rc::Retained, sel};
use objc2_app_kit::{
    NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceSessionDidResignActiveNotification,
    NSWorkspaceWillSleepNotification,
};
use objc2_foundation::{
    NSDistributedNotificationCenter, NSNotification, NSNotificationCenter,
    NSNotificationSuspensionBehavior, NSObject, ns_string,
};

struct Sink {
    tx: mpsc::Sender<OsLockEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl Sink {
    fn send(&self, event: OsLockEvent) {
        if self.tx.send(event).is_ok() {
            (self.wake)();
        }
    }
}

define_class!(
    // SAFETY: NSObject has no thread affinity. The callbacks only use a
    // thread-safe sender and repaint handle, never vault or UI references.
    #[unsafe(super(NSObject))]
    #[name = "RustPassSessionObserver"]
    #[ivars = Sink]
    struct Observer;

    impl Observer {
        #[unsafe(method(rpSessionLocked:))]
        fn session_locked(&self, _note: &NSNotification) {
            self.ivars().send(OsLockEvent::SessionLocked);
        }

        #[unsafe(method(rpSleep:))]
        fn sleep(&self, _note: &NSNotification) {
            self.ivars().send(OsLockEvent::SystemSuspend);
        }

        #[unsafe(method(rpWake:))]
        fn wake(&self, _note: &NSNotification) {
            // Resume processing any queued sleep request without re-locking a reopened vault.
            (self.ivars().wake)();
        }
    }
);

pub(super) struct WatcherGuard {
    observer: Retained<Observer>,
    workspace: Retained<NSNotificationCenter>,
    distributed: Retained<NSDistributedNotificationCenter>,
}

impl WatcherGuard {
    fn register(sink: Sink, workspace: Retained<NSNotificationCenter>) -> Self {
        let allocated = Observer::alloc().set_ivars(sink);
        // SAFETY: NSObject's designated initializer on a fresh instance.
        let observer: Retained<Observer> = unsafe { msg_send![super(allocated), init] };
        let distributed = NSDistributedNotificationCenter::defaultCenter();
        let guard = Self {
            observer,
            workspace,
            distributed,
        };
        // SAFETY: Each selector takes one NSNotification and returns void.
        // The guard retains the observer until both registrations are removed.
        unsafe {
            // Fast user switching and explicit screen locking use different centers.
            guard.workspace.addObserver_selector_name_object(
                &guard.observer,
                sel!(rpSessionLocked:),
                Some(NSWorkspaceSessionDidResignActiveNotification),
                None,
            );
            guard.workspace.addObserver_selector_name_object(
                &guard.observer,
                sel!(rpSleep:),
                Some(NSWorkspaceWillSleepNotification),
                None,
            );
            guard.workspace.addObserver_selector_name_object(
                &guard.observer,
                sel!(rpWake:),
                Some(NSWorkspaceDidWakeNotification),
                None,
            );
            // This distributed name is undocumented. Ignore all payload data
            // and never use distributed notifications to authorize an unlock.
            guard
                .distributed
                .addObserver_selector_name_object_suspensionBehavior(
                    &guard.observer,
                    sel!(rpSessionLocked:),
                    Some(ns_string!("com.apple.screenIsLocked")),
                    None,
                    NSNotificationSuspensionBehavior::DeliverImmediately,
                );
        }
        guard
    }
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        // SAFETY: Both centers and the registered observer are still retained.
        unsafe {
            self.workspace.removeObserver(&self.observer);
            self.distributed
                .removeObserver_name_object(&self.observer, None, None);
        }
    }
}

pub(super) fn start_platform(
    tx: mpsc::Sender<OsLockEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> Option<WatcherGuard> {
    let center = NSWorkspace::sharedWorkspace().notificationCenter();
    Some(WatcherGuard::register(Sink { tx, wake }, center))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{RustPassApp, VaultSession};
    use crate::cli::GuiCliArgs;
    use crate::crypto::kdf::MasterCredentials;
    use crate::model::Database;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn with_sleep_watcher(test: impl FnOnce(&mut RustPassApp, &NSNotificationCenter)) {
        objc2::rc::autoreleasepool(|_| {
            let center = NSNotificationCenter::new();
            let (tx, rx) = mpsc::channel();
            let _guard = WatcherGuard::register(
                Sink {
                    tx,
                    wake: Arc::new(|| {}),
                },
                center.clone(),
            );
            let mut app = RustPassApp::new_for_test(&Default::default(), GuiCliArgs::default());
            app.settings.lock_on_suspend = true;
            app.os_lock_watcher = Some(super::super::OsLockWatcher::from_receiver(rx));
            app.sessions.push(VaultSession::from_unlocked(
                None,
                MasterCredentials::default(),
                Database::new("Test"),
            ));
            // SAFETY: Use the AppKit notification name on a private center.
            unsafe { center.postNotificationName_object(NSWorkspaceWillSleepNotification, None) };
            test(&mut app, &center);
        });
    }

    #[test]
    fn pending_sleep_locks_on_first_poll_after_wake() {
        with_sleep_watcher(|app, center| {
            assert!(app.sessions[0].db.is_some());
            // SAFETY: Only the test observer receives this notification.
            unsafe { center.postNotificationName_object(NSWorkspaceDidWakeNotification, None) };
            app.poll_os_lock_events();
            assert!(app.sessions[0].db.is_none());
        });
    }

    #[test]
    fn delayed_wake_does_not_relock_after_manual_unlock() {
        with_sleep_watcher(|app, center| {
            let db = app.sessions[0].db.clone().unwrap();
            app.poll_os_lock_events();
            assert!(app.sessions[0].db.is_none());
            // Simulate unlocking the same vault before DidWake is delivered.
            app.sessions[0].db = Some(db);
            // SAFETY: Only the test observer receives this notification.
            unsafe { center.postNotificationName_object(NSWorkspaceDidWakeNotification, None) };
            app.poll_os_lock_events();
            assert!(app.sessions[0].db.is_some());
        });
    }

    #[test]
    fn workspace_events_wake_the_ui_and_stop_on_drop() {
        objc2::rc::autoreleasepool(|_| {
            // Never post simulated power or session events to the system.
            let center = NSNotificationCenter::new();
            let (tx, rx) = mpsc::channel();
            let count = Arc::new(AtomicUsize::new(0));
            let calls = count.clone();
            let guard = WatcherGuard::register(
                Sink {
                    tx,
                    wake: Arc::new(move || {
                        calls.fetch_add(1, Ordering::Relaxed);
                    }),
                },
                center.clone(),
            );
            // Keep the observer alive to test explicit unregistration.
            let _observer = guard.observer.clone();
            // SAFETY: AppKit notification constants are valid and no sender is required.
            unsafe {
                center.postNotificationName_object(ns_string!("RustPassUnrelated"), None);
                center.postNotificationName_object(
                    NSWorkspaceSessionDidResignActiveNotification,
                    None,
                );
                center.postNotificationName_object(NSWorkspaceWillSleepNotification, None);
                center.postNotificationName_object(NSWorkspaceDidWakeNotification, None);
                drop(guard);
                center.postNotificationName_object(NSWorkspaceWillSleepNotification, None);
            }
            assert_eq!(
                rx.try_iter().collect::<Vec<_>>(),
                [OsLockEvent::SessionLocked, OsLockEvent::SystemSuspend]
            );
            assert_eq!(count.load(Ordering::Relaxed), 3);
        });
    }
}
