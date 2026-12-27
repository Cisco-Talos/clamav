//! Reentrant NSS syscall boundary. Copies the username before its caller-owned
//! backing buffer is released; never exposes libc's passwd pointers.
//! Resolve event UIDs to account names; configured exclusions stay literal.
#![allow(unsafe_code)]
use std::{
    ffi::{CStr, OsString},
    io,
    os::unix::ffi::OsStringExt,
};

pub(super) fn username(uid: u32) -> io::Result<Option<OsString>> {
    let mut buffer = vec![0u8; 16_384];
    loop {
        let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        // SAFETY: record is writable storage for one passwd; buffer is a Vec
        // that owns buffer.len() writable bytes, passed with its true length;
        // result is a live out-pointer. All three outlive the call. getpwuid_r
        // returns its error number directly, independent of errno.
        let code = unsafe {
            libc::getpwuid_r(
                uid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if code == libc::ERANGE && buffer.len() < 1_048_576 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        // NSS implementations can return ENOENT/ESRCH for an absent account.
        if code == libc::ENOENT || code == libc::ESRCH {
            return Ok(None);
        }
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        if result.is_null() {
            return Ok(None);
        }
        // SAFETY: code == 0 and a non-null result (both checked above) mean
        // getpwuid_r filled `record`, so assume_init is valid. pw_name is
        // checked non-null here, and POSIX has it point to a NUL-terminated
        // string stored in `buffer` (not checked: it is the NSS module's
        // contract), which is still alive and unmodified; the bytes are
        // copied out before `buffer` can be dropped or reused.
        let name = unsafe {
            let record = record.assume_init();
            if record.pw_name.is_null() {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            CStr::from_ptr(record.pw_name).to_bytes().to_vec()
        };
        return Ok(Some(OsString::from_vec(name)));
    }
}
