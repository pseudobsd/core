//! Console notification ("toast") wrapper (ITEM-257 #257.4).
//!
//! One call: libkernel's `sceKernelSendNotificationRequest`, with the
//! type-0 request zsshd sends (`~/code/zsshd` commit 12e178c,
//! `src/platform/pal_notification.c:48-64` struct, `:66-68` declaration,
//! `:87-109` send). It is in libkernel, which every payload links, so it
//! adds no library: psshd still links neither libSceSystemService (CLAUDE.md
//! "PS5 SDK rules") nor libSceNotification (ps5-rust's `notify` feature stays
//! off, `Cargo.toml`). Why this form: `docs/records/installer-257.md` "257.3".
//!
//! Declaration: zsshd declares the call `__attribute__((weak))` and skips it
//! when unresolved. psshd's platform code declares SDK symbols as plain
//! `extern "C"` (e.g. `rfork_thread`, `child.rs`) and loads optional
//! libraries with `dlopen` (`builtins/reboot.rs`); Rust has no stable weak
//! linkage (`#[linkage]` is a nightly feature this crate does not enable), so
//! this is a plain import. The SDK's libkernel stub exports the symbol
//! (`llvm-nm -D target/lib/libkernel.so`, record "257.4").
//!
//! The message text is never logged here: 257.6 passes the first-login
//! password through it. Errors carry only a kind and a return code.
//!
//! On the host there is no console: `send` records the message (as the
//! kernel would have received it, after truncation and cleaning) in an
//! in-memory list that tests read with `sent()` / `take_sent()`.

/// Size of each of the three string fields (zsshd `pal_notification.c:61-63`:
/// `char message[1024]; char icon_uri[1024]; char unk[1024];`).
pub const FIELD_LEN: usize = 1024;

/// Longest message carried: one byte is kept for the terminating NUL.
pub const MESSAGE_MAX: usize = FIELD_LEN - 1;

/// The icon zsshd uses by default (`pal_notification.c:94-96,104-105`:
/// `"cxml://psnotification/tex_%s"` with `"icon_system"`).
pub const ICON_URI: &[u8] = b"cxml://psnotification/tex_icon_system";

/// The kernel request, mirroring zsshd's `notify_request_t`
/// (`pal_notification.c:48-64`) field for field: eleven `int32_t`, one
/// `uint8_t`, three `char[1024]`. The fields before `message` total 45 bytes
/// (zsshd's comment, `:45-46`), so `message` is at offset 45, `icon_uri` at
/// 1069, `unk` at 2093; `repr(C)` pads the end to the 4-byte alignment, so
/// the size is 3120 (0xC30, the size etaHEN's copy of this struct states,
/// record "257.3" Sources). The host test checks every offset and the size.
#[repr(C)]
pub struct NotifyRequest {
    /// 0 = `NotificationRequest` (zsshd `:98`).
    pub kind: i32,
    pub req_id: i32,
    pub priority: i32,
    pub msg_id: i32,
    /// -1 (zsshd `:99`).
    pub target_id: i32,
    pub user_id: i32,
    pub unk1: i32,
    pub unk2: i32,
    pub app_id: i32,
    pub error_num: i32,
    pub unk3: i32,
    /// 1: `icon_uri` names the icon (zsshd `:100`).
    pub use_icon_image_uri: u8,
    pub message: [u8; FIELD_LEN],
    pub icon_uri: [u8; FIELD_LEN],
    pub unk: [u8; FIELD_LEN],
}

/// Why a notification was not sent. Never carries the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyError {
    /// The message was empty (zsshd sends nothing for an empty message, `:88`).
    Empty,
    /// The kernel call returned this negative value.
    Kernel(i32),
}

impl std::fmt::Display for NotifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotifyError::Empty => write!(f, "notification: empty message"),
            NotifyError::Kernel(rc) => write!(f, "notification: kernel request failed ({})", rc),
        }
    }
}

impl std::error::Error for NotifyError {}

/// The byte `b` as it goes into the message field: printable ASCII, `\n` and
/// `\t` as they are; any other byte (NUL, other control bytes, each byte of a
/// non-ASCII character) as `?`, so the field holds ASCII and its only NUL is
/// the terminator.
fn clean(b: u8) -> u8 {
    match b {
        b'\n' | b'\t' | 0x20..=0x7e => b,
        _ => b'?',
    }
}

/// Build the type-0 request for `msg`: at most `MESSAGE_MAX` bytes of it
/// (cleaned per `clean`), then NUL; target -1, the system icon, every other
/// field 0 (zsshd `:96-105`).
pub fn build_request(msg: &str) -> NotifyRequest {
    let mut req = NotifyRequest {
        kind: 0,
        req_id: 0,
        priority: 0,
        msg_id: 0,
        target_id: -1,
        user_id: 0,
        unk1: 0,
        unk2: 0,
        app_id: 0,
        error_num: 0,
        unk3: 0,
        use_icon_image_uri: 1,
        message: [0; FIELD_LEN],
        icon_uri: [0; FIELD_LEN],
        unk: [0; FIELD_LEN],
    };
    for (d, &s) in req.message[..MESSAGE_MAX].iter_mut().zip(msg.as_bytes()) {
        *d = clean(s);
    }
    req.icon_uri[..ICON_URI.len()].copy_from_slice(ICON_URI);
    req
}

/// Show `msg` as a console notification. Long messages are cut at
/// `MESSAGE_MAX` bytes; non-ASCII and control bytes other than `\n`/`\t`
/// become `?`. The text is never logged.
pub fn send(msg: &str) -> Result<(), NotifyError> {
    if msg.is_empty() {
        return Err(NotifyError::Empty);
    }
    let mut req = build_request(msg);
    let r = imp::submit(&mut req);
    // #257.6 passes the first-login password: zero the stack copy of the
    // text once the kernel has it (volatile, so the store is kept).
    for b in req.message.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference to one byte.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    r
}

#[cfg(target_vendor = "sie")]
mod imp {
    use super::{NotifyError, NotifyRequest};

    // libkernel; prototype as zsshd declares it (`pal_notification.c:66-68`):
    // `int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int)`.
    extern "C" {
        fn sceKernelSendNotificationRequest(
            device: libc::c_int,
            req: *mut NotifyRequest,
            size: libc::size_t,
            blocking: libc::c_int,
        ) -> libc::c_int;
    }

    pub(super) fn submit(req: &mut NotifyRequest) -> Result<(), NotifyError> {
        // SAFETY: `req` is a valid, initialised request of the size passed;
        // arguments as zsshd passes them (`pal_notification.c:107`).
        let rc = unsafe {
            sceKernelSendNotificationRequest(0, req, core::mem::size_of::<NotifyRequest>(), 0)
        };
        if rc < 0 {
            Err(NotifyError::Kernel(rc))
        } else {
            Ok(())
        }
    }
}

#[cfg(not(target_vendor = "sie"))]
mod imp {
    use super::{NotifyError, NotifyRequest};
    use std::sync::Mutex;

    /// Every message "sent" on the host, as the kernel would have read it.
    pub(super) static SENT: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pub(super) fn submit(req: &mut NotifyRequest) -> Result<(), NotifyError> {
        let end = req.message.iter().position(|&b| b == 0).unwrap_or(req.message.len());
        // The field holds ASCII only (`clean`), so this never replaces.
        let text = String::from_utf8_lossy(&req.message[..end]).into_owned();
        SENT.lock().unwrap_or_else(|e| e.into_inner()).push(text);
        Ok(())
    }
}

/// Host only: the messages `send` recorded so far, oldest first.
#[cfg(not(target_vendor = "sie"))]
pub fn sent() -> Vec<String> {
    imp::SENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Host only: the recorded messages, emptying the record.
#[cfg(not(target_vendor = "sie"))]
pub fn take_sent() -> Vec<String> {
    std::mem::take(&mut *imp::SENT.lock().unwrap_or_else(|e| e.into_inner()))
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout_matches_zsshd() {
        // zsshd pal_notification.c:48-64: 11 x int32 at 0..44, uint8 at 44,
        // then three char[1024]; 3117 bytes padded to 3120 (0xC30).
        assert_eq!(offset_of!(NotifyRequest, kind), 0);
        assert_eq!(offset_of!(NotifyRequest, req_id), 4);
        assert_eq!(offset_of!(NotifyRequest, priority), 8);
        assert_eq!(offset_of!(NotifyRequest, msg_id), 12);
        assert_eq!(offset_of!(NotifyRequest, target_id), 16);
        assert_eq!(offset_of!(NotifyRequest, user_id), 20);
        assert_eq!(offset_of!(NotifyRequest, unk1), 24);
        assert_eq!(offset_of!(NotifyRequest, unk2), 28);
        assert_eq!(offset_of!(NotifyRequest, app_id), 32);
        assert_eq!(offset_of!(NotifyRequest, error_num), 36);
        assert_eq!(offset_of!(NotifyRequest, unk3), 40);
        assert_eq!(offset_of!(NotifyRequest, use_icon_image_uri), 44);
        assert_eq!(offset_of!(NotifyRequest, message), 45);
        assert_eq!(offset_of!(NotifyRequest, icon_uri), 1069);
        assert_eq!(offset_of!(NotifyRequest, unk), 2093);
        assert_eq!(size_of::<NotifyRequest>(), 0xC30);
    }

    #[test]
    fn request_fields_are_zsshds() {
        let r = build_request("hi");
        assert_eq!(r.kind, 0);
        assert_eq!(r.target_id, -1);
        assert_eq!(r.use_icon_image_uri, 1);
        assert_eq!(
            (r.req_id, r.priority, r.msg_id, r.user_id, r.unk1, r.unk2, r.app_id, r.error_num, r.unk3),
            (0, 0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(&r.message[..3], b"hi\0");
        assert_eq!(&r.icon_uri[..ICON_URI.len()], ICON_URI);
        assert_eq!(r.icon_uri[ICON_URI.len()], 0);
        assert!(r.unk.iter().all(|&b| b == 0));
    }

    #[test]
    fn long_message_truncated_with_nul_at_limit() {
        let exact = "a".repeat(MESSAGE_MAX);
        let r = build_request(&exact);
        assert!(r.message[..MESSAGE_MAX].iter().all(|&b| b == b'a'));
        assert_eq!(r.message[MESSAGE_MAX], 0);

        let long = "b".repeat(FIELD_LEN + 50);
        let r = build_request(&long);
        assert!(r.message[..MESSAGE_MAX].iter().all(|&b| b == b'b'));
        assert_eq!(r.message[FIELD_LEN - 1], 0);
        // Nothing spills into the next field.
        assert_eq!(&r.icon_uri[..ICON_URI.len()], ICON_URI);
    }

    #[test]
    fn non_ascii_and_controls_become_question_marks() {
        let r = build_request("a\u{e9}\0b\nc\td\x07");
        // e-acute is two UTF-8 bytes, each one '?'.
        assert_eq!(&r.message[..11], b"a???b\nc\td?\0");
    }

    #[test]
    fn host_stub_records_the_sent_text() {
        let msg = "psshd first login\nuser: psbsd\nstub-check-257-4";
        assert_eq!(send(msg), Ok(()));
        let long = format!("stub-long-257-4{}", "x".repeat(2000));
        assert_eq!(send(&long), Ok(()));
        let got = sent();
        assert!(got.iter().any(|m| m == msg));
        assert!(got.iter().any(|m| m.len() == MESSAGE_MAX && long.starts_with(m.as_str())));
        assert_eq!(send(""), Err(NotifyError::Empty));
    }

    #[test]
    fn error_text_has_no_message() {
        assert_eq!(NotifyError::Kernel(-5).to_string(), "notification: kernel request failed (-5)");
    }
}
