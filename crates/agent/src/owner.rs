//! Which account owns a process, on Windows.
//!
//! The agent runs under an account without rights, which cannot look into the
//! processes of other users. A second service does this one thing for it, as
//! SYSTEM: it takes a process id and returns the name of an account. Only the
//! agent can open its pipe, and only administrators can create one with this
//! name.

use anyhow::{Context, Result};
use std::{
    ffi::c_void,
    fs::OpenOptions,
    future::Future,
    io::{self, Read, Write},
    os::windows::fs::OpenOptionsExt,
    ptr::{null, null_mut},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_PIPE_BUSY, HANDLE},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        GetTokenInformation, LookupAccountSidW, SECURITY_ATTRIBUTES, SidTypeUnknown, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::SECURITY_IDENTIFICATION,
    System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
};

const PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\SaiphOwner";

/// SYSTEM, administrators, and `NT SERVICE\SaiphAgent`, whose number Windows
/// derives from the name of the service.
const ACCESS: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)\
    (A;;GRGW;;;S-1-5-80-1103712476-1995360141-2330390466-203486102-116584773)";

/// Answers until `stop` resolves.
pub async fn serve(stop: impl Future<Output = ()>) -> Result<()> {
    let sddl: Vec<u16> = ACCESS.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SAFETY: the text ends in a zero, and the result is only used on success.
    // It is needed for as long as the service runs, so it is never freed.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error()).context("access rules of the pipe");
    }
    let open = |first| {
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: the attributes and what they point to outlive the call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .create_with_security_attributes_raw(PIPE, (&raw mut attributes).cast::<c_void>())
        }
    };
    let mut waiting = open(true).context("creating the pipe")?;
    tokio::pin!(stop);
    loop {
        tokio::select! {
            // One that failed gets no answer, and the next gets a new pipe.
            _ = waiting.connect() => {}
            () = &mut stop => return Ok(()),
        }
        let pipe = std::mem::replace(&mut waiting, open(false)?);
        tokio::spawn(tokio::time::timeout(Duration::from_secs(1), answer(pipe)));
    }
}

async fn answer(mut pipe: NamedPipeServer) -> io::Result<()> {
    let pid = pipe.read_u32().await?;
    let name = account_of(pid).unwrap_or_default();
    pipe.write_u16(name.len() as u16).await?;
    pipe.write_all(name.as_bytes()).await?;
    // Closing first could throw away what was not read yet.
    pipe.read_u8().await.map(|_| ())
}

/// Asks the service. `None` if it does not run or does not know.
pub fn ask(pid: u32) -> Option<String> {
    for _ in 0..20 {
        let pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(PIPE);
        let mut pipe = match pipe {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            pipe => pipe.ok()?,
        };
        pipe.write_all(&pid.to_be_bytes()).ok()?;
        let mut length = [0; 2];
        pipe.read_exact(&mut length).ok()?;
        let mut name = vec![0; u16::from_be_bytes(length).into()];
        pipe.read_exact(&mut name).ok()?;
        return String::from_utf8(name).ok().filter(|n| !n.is_empty());
    }
    None
}

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by this module and not yet closed.
        unsafe { CloseHandle(self.0) };
    }
}

pub fn account_of(pid: u32) -> Option<String> {
    // SAFETY: every pointer refers to a live local of sufficient size, and
    // results are only read after the call that fills them succeeded.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let process = Owned(process);
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(process.0, TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let token = Owned(token);
        let mut info = [0u64; 32];
        let mut used = 0;
        if GetTokenInformation(
            token.0,
            TokenUser,
            info.as_mut_ptr().cast(),
            size_of_val(&info) as u32,
            &mut used,
        ) == 0
        {
            return None;
        }
        let sid = (*info.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
        let (mut name_len, mut domain_len) = (256, 256);
        let mut kind = SidTypeUnknown;
        if LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        ) == 0
        {
            return None;
        }
        let text = |s: &[u16], n: u32| String::from_utf16_lossy(&s[..n as usize]);
        Some(format!(
            r"{}\{}",
            text(&domain, domain_len),
            text(&name, name_len)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_has_an_owner() {
        let name = account_of(std::process::id()).unwrap();
        let me = std::env::var("USERNAME").unwrap();
        assert!(name.ends_with(&format!(r"\{me}")), "{name}");
        assert_eq!(account_of(u32::MAX), None);
    }
}
