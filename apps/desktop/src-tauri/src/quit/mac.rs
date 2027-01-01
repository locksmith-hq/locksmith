//! Quit in the Dock. It reaches the app as an Apple event, as a shutdown does, and as any program can send one, agents too.
//! So the sender counts, which the system names: only the Dock's own program is the user. For all others the app ends as it
//! always did, and recording goes on.
#![allow(unsafe_code)] // The system's interface for it. Everything here runs on the main thread.

use objc2::rc::Retained;
use objc2::runtime::NSObject;
use objc2::{DefinedClass, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::NSRunningApplication;
use objc2_foundation::{MainThreadMarker, NSAppleEventDescriptor, NSAppleEventManager};
use tauri::AppHandle;

const fn code(name: [u8; 4]) -> u32 {
    u32::from_be_bytes(name)
}
/// `kCoreEventClass` and `kAEQuitApplication`.
const CLASS: u32 = code(*b"aevt");
const QUIT: u32 = code(*b"quit");
/// `keySenderPIDAttr`, which the system fills in, and `kAEQuitReason`, which a shutdown has.
const SENDER: u32 = code(*b"spid");
const REASON: u32 = code(*b"why?");
/// On the system's own disk, where nobody can write.
const DOCK: &str = "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock";

define_class!(
    // SAFETY: NSObject has no rules for those made from it, and this one has no `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = AppHandle]
    struct Hears;

    impl Hears {
        #[unsafe(method(quit:reply:))]
        fn quit(&self, event: &NSAppleEventDescriptor, _reply: &NSAppleEventDescriptor) {
            let app = self.ivars();
            if of_the_dock(event) {
                super::asked(app);
            } else {
                app.exit(0);
            }
        }
    }
);

fn of_the_dock(event: &NSAppleEventDescriptor) -> bool {
    if event.attributeDescriptorForKeyword(REASON).is_some() {
        return false;
    }
    let sender = event.attributeDescriptorForKeyword(SENDER);
    let program = sender
        .and_then(|s| NSRunningApplication::runningApplicationWithProcessIdentifier(s.int32Value()))
        .and_then(|a| a.executableURL())
        .and_then(|u| u.path());
    program.is_some_and(|p| p.to_string() == DOCK)
}

/// Takes the place of the system's own answer to it, which ends the app and tells nobody.
pub fn listen(app: AppHandle) {
    let Some(main) = MainThreadMarker::new() else {
        return;
    };
    let hears = Hears::alloc(main).set_ivars(app);
    // SAFETY: `init` of NSObject.
    let hears: Retained<Hears> = unsafe { msg_send![super(hears), init] };
    // SAFETY: the method takes the two descriptors that such a handler is given.
    unsafe {
        NSAppleEventManager::sharedAppleEventManager()
            .setEventHandler_andSelector_forEventClass_andEventID(
                &hears,
                sel!(quit:reply:),
                CLASS,
                QUIT,
            );
    }
    // The manager does not keep it, and the app needs it to its end.
    std::mem::forget(hears);
}
