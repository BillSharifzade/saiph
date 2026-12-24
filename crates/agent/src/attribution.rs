//! Which account, and what kind of client, opened a connection.

use saiph_core::model::Channel;
use std::net::SocketAddr;

/// Classifies a client by its `User-Agent`.
pub fn client(user_agent: Option<&str>) -> (Channel, Option<String>) {
    let Some(ua) = user_agent.filter(|s| !s.is_empty()) else {
        return (Channel::Cli, None);
    };
    let products = || {
        ua.split([' ', '('])
            .filter_map(|t| t.split_once('/').map(|(name, _)| name))
    };
    if !ua.starts_with("Mozilla/") {
        let name = products().next().or_else(|| ua.split_whitespace().next());
        return (Channel::Cli, name.map(str::to_owned));
    }
    if ua.contains("Electron/") {
        const PLATFORM: &[&str] = &["Mozilla", "AppleWebKit", "Chrome", "Electron", "Safari"];
        let name = products().find(|p| !PLATFORM.contains(p));
        return (Channel::Desktop, name.map(str::to_owned));
    }
    // Most specific first: every Chromium browser also claims to be Chrome.
    let browser = [
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("YaBrowser/", "Yandex Browser"),
        ("Vivaldi/", "Vivaldi"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]
    .into_iter()
    .find(|(token, _)| ua.contains(token));
    (Channel::Web, browser.map(|(_, name)| name.to_owned()))
}

pub async fn os_user(peer: SocketAddr) -> String {
    tokio::task::spawn_blocking(move || platform::os_user(peer))
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(target_os = "linux")]
mod platform {
    use nix::unistd::{Uid, User};
    use std::{fs, net::SocketAddr};

    /// The kernel lists each local socket with its owner's uid.
    pub fn os_user(peer: SocketAddr) -> Option<String> {
        let uid = ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .filter_map(|table| fs::read_to_string(table).ok())
            .find_map(|table| owner(&table, peer))?;
        let user = User::from_uid(Uid::from_raw(uid)).ok().flatten();
        Some(user.map_or_else(|| format!("uid:{uid}"), |u| u.name))
    }

    pub(super) fn owner(table: &str, local: SocketAddr) -> Option<u32> {
        let wanted = local_forms(local);
        table.lines().skip(1).find_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.nth(1)?;
            let uid = fields.nth(5)?;
            wanted
                .iter()
                .any(|w| w == address)
                .then(|| uid.parse().ok())?
        })
    }

    /// Addresses are printed as native-endian words, ports as plain hex. An
    /// IPv4 peer may belong to a dual-stack socket listed in the IPv6 table.
    fn local_forms(addr: SocketAddr) -> Vec<String> {
        let words = |bytes: &[u8]| -> String {
            bytes
                .as_chunks()
                .0
                .iter()
                .map(|w| format!("{:08X}", u32::from_ne_bytes(*w)))
                .collect()
        };
        let port = addr.port();
        match addr {
            SocketAddr::V4(a) => vec![
                format!("{}:{port:04X}", words(&a.ip().octets())),
                format!("{}:{port:04X}", words(&a.ip().to_ipv6_mapped().octets())),
            ],
            SocketAddr::V6(a) => vec![format!("{}:{port:04X}", words(&a.ip().octets()))],
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::{ffi::c_void, net::SocketAddr, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            TCP_TABLE_OWNER_PID_ALL,
        },
        Networking::WinSock::AF_INET,
        Security::{
            GetTokenInformation, LookupAccountSidW, SidTypeUnknown, TOKEN_QUERY, TOKEN_USER,
            TokenUser,
        },
        System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
    };

    /// The proxy only listens on 127.0.0.1, so the IPv4 table is enough.
    pub fn os_user(peer: SocketAddr) -> Option<String> {
        account_of(process_of(peer)?)
    }

    fn process_of(peer: SocketAddr) -> Option<u32> {
        let SocketAddr::V4(peer) = peer else {
            return None;
        };
        let mut size = 0u32;
        let table = |buffer: *mut c_void, size: &mut u32| unsafe {
            GetExtendedTcpTable(
                buffer,
                size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        table(null_mut(), &mut size);
        // The table can grow between the two calls, so leave some room.
        size += 4096;
        let mut buffer = vec![0u32; size as usize / 4 + 1];
        if table(buffer.as_mut_ptr().cast(), &mut size) != 0 {
            return None;
        }
        // SAFETY: the call succeeded, so the buffer holds a row count followed
        // by that many rows, and `u32` gives it the required alignment.
        let rows: &[MIB_TCPROW_OWNER_PID] = unsafe {
            let head = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
            std::slice::from_raw_parts(
                (&raw const (*head).table).cast(),
                (*head).dwNumEntries as usize,
            )
        };
        rows.iter()
            .find(|r| {
                r.dwLocalAddr == u32::from_ne_bytes(peer.ip().octets())
                    && u16::from_be(r.dwLocalPort as u16) == peer.port()
            })
            .map(|r| r.dwOwningPid)
    }

    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by this module and not yet closed.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn account_of(pid: u32) -> Option<String> {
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
                std::ptr::null(),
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
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    pub fn os_user(_: std::net::SocketAddr) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_are_told_apart() {
        let chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
        let edge = format!("{chrome} Edg/143.0.0.0");
        let electron = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.0.3 Chrome/140.0 Electron/38.0 Safari/537.36";
        let of = |ua: &str| {
            let (channel, app) = client(Some(ua));
            (channel, app.unwrap_or_default())
        };
        assert_eq!(of(chrome), (Channel::Web, "Chrome".into()));
        assert_eq!(of(&edge), (Channel::Web, "Edge".into()));
        assert_eq!(of(electron), (Channel::Desktop, "Claude".into()));
        assert_eq!(
            of("claude-cli/2.1 (external, cli)"),
            (Channel::Cli, "claude-cli".into())
        );
        assert_eq!(client(None), (Channel::Cli, None));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_is_traced_to_its_owner() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_, peer) = listener.accept().unwrap();
        let me = nix::unistd::User::from_uid(nix::unistd::getuid())
            .unwrap()
            .unwrap();
        assert_eq!(os_user(peer).await, me.name);
    }
}
