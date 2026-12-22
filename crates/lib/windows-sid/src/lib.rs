//! Whose a thing is on Windows: the security identifier of the user this process runs as, and
//! of the owner of an object the process has a handle to, each in its string form.
//!
//! Windows tells these only through calls that take raw pointers. This crate is where the
//! project's `unsafe` for them lives, behind functions that are safe to call.

#![cfg(windows)]

use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _};

/// A security identifier in its string form, such as `S-1-5-21-1004336348-1177238915-1001`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sid(String);

impl Sid {
    /// The identifier's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// How many 8-byte words the buffer for the process's user has. The user's entry and the
/// largest identifier there is take 84 bytes of its 128.
const TOKEN_USER_WORDS: usize = 16;

/// The buffer's size in bytes, as Windows is told it.
const TOKEN_USER_BYTES: u32 = 128;

/// The user this process runs as.
#[expect(
    unsafe_code,
    reason = "Windows tells a process's user only through calls that take raw pointers"
)]
pub fn current_user() -> std::io::Result<Sid> {
    let mut token = std::ptr::null_mut();
    // SAFETY: the process handle is the pseudo handle of this process, which is always valid
    // and isn't closed; `token` is a place for one handle, which the call fills on success.
    let opened = unsafe {
        windows_sys::Win32::System::Threading::OpenProcessToken(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
            windows_sys::Win32::Security::TOKEN_QUERY,
            &raw mut token,
        )
    };
    if opened == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `token` is an open handle that nothing else owns; it is
    // closed when this value goes.
    let token = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(token) };
    // Words, so that the buffer is aligned for the entry Windows writes at its start.
    let mut buffer = [0_u64; TOKEN_USER_WORDS];
    let mut written = 0_u32;
    // SAFETY: `token` is open for querying; the buffer is writable for the size given, which
    // is its own; `written` is a place for one number.
    let got = unsafe {
        windows_sys::Win32::Security::GetTokenInformation(
            token.as_raw_handle(),
            windows_sys::Win32::Security::TokenUser,
            buffer.as_mut_ptr().cast(),
            TOKEN_USER_BYTES,
            &raw mut written,
        )
    };
    if got == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so the buffer starts with a `TOKEN_USER`, for which it is
    // aligned and large enough.
    let user = unsafe {
        buffer
            .as_ptr()
            .cast::<windows_sys::Win32::Security::TOKEN_USER>()
            .read()
    };
    // SAFETY: the entry's identifier is a valid one that lies in `buffer`, which is alive.
    unsafe { text_of(user.User.Sid) }
}

/// The owner of the object `object` is a handle to, such as a named pipe. The handle has to
/// allow reading the object's security, as one opened for reading does.
#[expect(
    unsafe_code,
    reason = "Windows tells an object's owner only through calls that take raw pointers"
)]
pub fn owner(object: std::os::windows::io::BorrowedHandle<'_>) -> std::io::Result<Sid> {
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: `object` is an open handle for as long as it is borrowed; `owner` and
    // `descriptor` are places for one pointer each, and the parts not asked for are null.
    let error = unsafe {
        windows_sys::Win32::Security::Authorization::GetSecurityInfo(
            object.as_raw_handle(),
            windows_sys::Win32::Security::Authorization::SE_KERNEL_OBJECT,
            windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if error != 0 {
        return Err(std::io::Error::from_raw_os_error(error.cast_signed()));
    }
    let text = if owner.is_null() {
        Err(std::io::Error::other("the object has no owner"))
    } else {
        // SAFETY: the call succeeded and gave an owner, which is a valid identifier that lies
        // in `descriptor`, freed only below.
        unsafe { text_of(owner) }
    };
    // SAFETY: the call succeeded, so `descriptor` is memory it allocated for the caller to
    // free this way, and nothing refers to it any more.
    unsafe { windows_sys::Win32::Foundation::LocalFree(descriptor) };
    text
}

/// The string form of the identifier at `sid`.
///
/// # Safety
///
/// `sid` points to a valid security identifier, which stays alive for the call.
#[expect(
    unsafe_code,
    reason = "Windows writes an identifier's text to memory it hands over as a raw pointer"
)]
unsafe fn text_of(sid: windows_sys::Win32::Security::PSID) -> std::io::Result<Sid> {
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` is a valid identifier, by this function's contract; `text` is a place for
    // one pointer.
    let converted = unsafe {
        windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &raw mut text)
    };
    if converted == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut len = 0;
    // SAFETY: the call succeeded, so `text` is a string that ends with a zero, and each read
    // is at or before that zero.
    while unsafe { text.add(len).read() } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units before the zero are the string's, initialized and alive.
    let units = unsafe { std::slice::from_raw_parts(text, len) };
    let sid = Sid(String::from_utf16_lossy(units));
    // SAFETY: `text` is memory the call allocated for the caller to free this way, and
    // `units`, the only reference into it, isn't used again.
    unsafe { windows_sys::Win32::Foundation::LocalFree(text.cast()) };
    Ok(sid)
}

#[cfg(test)]
mod tests {
    #[test]
    fn this_process_is_its_users() {
        let user = super::current_user().unwrap();
        assert!(user.as_str().starts_with("S-1-"), "{user}");
        assert_eq!(super::current_user().unwrap(), user);
        // A process is an object with an owner, and a handle to a child allows reading it.
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "exit"])
            .spawn()
            .unwrap();
        let owner = super::owner(std::os::windows::io::AsHandle::as_handle(&child));
        child.wait().unwrap();
        let owner = owner.unwrap();
        assert!(owner.as_str().starts_with("S-1-"), "{owner}");
    }
}
