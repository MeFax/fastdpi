//! Socket owner lookup through the IP Helper API (fallback for when the
//! WinDivert socket layer did not report a connection in time).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Owning PID of a TCP connection (GetExtendedTcpTable /
/// TCP_TABLE_OWNER_PID_CONNECTIONS, IPv4 or IPv6 by `local`'s family).
///
/// IPv4-mapped IPv6 addresses are treated as IPv4, and an IPv4 connection
/// not found in the IPv4 table is also looked up (as mapped addresses) in
/// the IPv6 table, which is where dual-stack sockets appear. An unspecified
/// `local` IP matches any local address. Connections without an owner
/// (TIME_WAIT, PID 0) yield `None`, as does every query on non-Windows.
pub fn tcp_owner(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    match (canonical(local), canonical(remote)) {
        (SocketAddr::V4(l), SocketAddr::V4(r)) => {
            imp::tcp4_owner(l, r).or_else(|| imp::tcp6_owner(mapped(l), mapped(r)))
        }
        (SocketAddr::V6(l), SocketAddr::V6(r)) => imp::tcp6_owner(l, r),
        _ => None,
    }
}

/// Owning PID of a UDP socket bound to `local_port` (GetExtendedUdpTable /
/// UDP_TABLE_OWNER_PID); `ipv6` selects the table.
///
/// For IPv4, a port not found in the IPv4 table is also matched against
/// dual-stack IPv6 sockets (bound to `::` or an IPv4-mapped address).
/// Always `None` on non-Windows.
pub fn udp_owner(local_port: u16, ipv6: bool) -> Option<u32> {
    if ipv6 {
        imp::udp6_owner(local_port, false)
    } else {
        imp::udp4_owner(local_port).or_else(|| imp::udp6_owner(local_port, true))
    }
}

/// IPv4-mapped IPv6 socket addresses become plain IPv4 ones.
fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        v4 => v4,
    }
}

fn mapped(addr: SocketAddrV4) -> SocketAddrV6 {
    SocketAddrV6::new(addr.ip().to_ipv6_mapped(), addr.port(), 0, 0)
}

/// True when a table address satisfies the queried one (unspecified =
/// wildcard).
#[cfg_attr(not(windows), allow(dead_code))]
fn ip_matches(wanted: IpAddr, actual: IpAddr) -> bool {
    wanted.is_unspecified() || wanted == actual
}

/// Decodes a table port: network byte order in the low 16 bits of a DWORD.
#[cfg_attr(not(windows), allow(dead_code))]
fn port(raw: u32) -> u16 {
    // Truncation keeps exactly the low 16 bits, which hold the port.
    u16::from_be(raw as u16)
}

/// Decodes a table IPv4 address: the DWORD's in-memory bytes are the octets.
#[cfg_attr(not(windows), allow(dead_code))]
fn ipv4(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

/// True for the addresses a dual-stack socket can be bound to.
#[cfg_attr(not(windows), allow(dead_code))]
fn dual_stack_bind(addr: Ipv6Addr) -> bool {
    addr.is_unspecified() || addr.to_ipv4_mapped().is_some()
}

#[cfg(windows)]
mod imp {
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::mem::offset_of;
    use std::net::{IpAddr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    use super::{dual_stack_bind, ip_matches, ipv4, port};

    /// Initial per-thread buffer: 16 KiB (in u64 units for 8-byte alignment).
    const INITIAL_WORDS: usize = 16 * 1024 / 8;
    /// Refuse to grow beyond 64 MiB (a corrupt size must not exhaust memory).
    const MAX_BYTES: usize = 64 * 1024 * 1024;
    /// The table can grow between the sizing call and the next attempt.
    const MAX_ATTEMPTS: usize = 8;

    thread_local! {
        /// Reused table buffer: the lookup runs on packet worker threads.
        static BUFFER: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }

    /// Plain-old-data table rows: every bit pattern is a valid value.
    ///
    /// # Safety
    /// Implementors must be `repr(C)` structs made only of integers/arrays.
    unsafe trait Row: Copy {}
    // SAFETY: all four are repr(C) structs of u32 / [u8; 16] fields.
    unsafe impl Row for MIB_TCPROW_OWNER_PID {}
    // SAFETY: see above.
    unsafe impl Row for MIB_TCP6ROW_OWNER_PID {}
    // SAFETY: see above.
    unsafe impl Row for MIB_UDPROW_OWNER_PID {}
    // SAFETY: see above.
    unsafe impl Row for MIB_UDP6ROW_OWNER_PID {}

    /// Fills a (thread-local, reused) buffer via `fetch` — retrying with the
    /// size the API asks for — and scans its rows with `visit` until it
    /// returns `Some`. `header` is the byte offset of the first row.
    fn scan<T: Row>(
        fetch: impl Fn(*mut c_void, *mut u32) -> u32,
        header: usize,
        visit: impl FnMut(&T) -> Option<u32>,
    ) -> Option<u32> {
        BUFFER.with(|cell| match cell.try_borrow_mut() {
            Ok(mut buf) => scan_in(&mut buf, fetch, header, visit),
            // Re-entrant use (cannot happen today): fall back to a fresh buffer.
            Err(_) => scan_in(&mut Vec::new(), fetch, header, visit),
        })
    }

    fn scan_in<T: Row>(
        buf: &mut Vec<u64>,
        fetch: impl Fn(*mut c_void, *mut u32) -> u32,
        header: usize,
        mut visit: impl FnMut(&T) -> Option<u32>,
    ) -> Option<u32> {
        if buf.len() < INITIAL_WORDS {
            buf.resize(INITIAL_WORDS, 0);
        }
        for _ in 0..MAX_ATTEMPTS {
            let capacity = buf.len() * 8;
            let mut size = u32::try_from(capacity).unwrap_or(u32::MAX);
            let rc = fetch(buf.as_mut_ptr().cast(), &mut size);
            match rc {
                NO_ERROR => {
                    // SAFETY: the Vec<u64> owns `capacity` initialized bytes.
                    let bytes =
                        unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), capacity) };
                    return rows::<T>(bytes, header).find_map(|row| visit(&row));
                }
                ERROR_INSUFFICIENT_BUFFER => {
                    // Head-room for connections opened before the next call.
                    let wanted = (size as usize)
                        .saturating_add(size as usize / 8)
                        .saturating_add(4096);
                    if wanted > MAX_BYTES {
                        return None;
                    }
                    buf.resize(wanted.div_ceil(8).max(buf.len() + 1), 0);
                }
                _ => return None,
            }
        }
        None
    }

    /// Iterates the rows of a MIB table: a u32 count followed by rows at
    /// `header`. The count is clamped to what actually fits in `bytes`.
    fn rows<T: Row>(bytes: &[u8], header: usize) -> impl Iterator<Item = T> + '_ {
        let count = bytes
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, |b| u32::from_ne_bytes(b) as usize);
        let body = bytes.get(header..).unwrap_or_default();
        let n = count.min(body.len() / size_of::<T>());
        (0..n).map(move |i| {
            // SAFETY: `i < n` keeps the read inside `body`; `T: Row` makes any
            // bit pattern valid; read_unaligned has no alignment requirement.
            unsafe { std::ptr::read_unaligned(body.as_ptr().add(i * size_of::<T>()).cast::<T>()) }
        })
    }

    fn owner(pid: u32) -> Option<u32> {
        (pid != 0).then_some(pid)
    }

    pub(super) fn tcp4_owner(local: SocketAddrV4, remote: SocketAddrV4) -> Option<u32> {
        scan::<MIB_TCPROW_OWNER_PID>(
            // SAFETY: `buf`/`size` describe a writable buffer of `*size` bytes.
            |buf, size| unsafe {
                GetExtendedTcpTable(
                    buf,
                    size,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            },
            offset_of!(MIB_TCPTABLE_OWNER_PID, table),
            |row| {
                let hit = port(row.dwLocalPort) == local.port()
                    && port(row.dwRemotePort) == remote.port()
                    && ip_matches(IpAddr::V4(*local.ip()), IpAddr::V4(ipv4(row.dwLocalAddr)))
                    && ipv4(row.dwRemoteAddr) == *remote.ip();
                if hit { owner(row.dwOwningPid) } else { None }
            },
        )
    }

    pub(super) fn tcp6_owner(local: SocketAddrV6, remote: SocketAddrV6) -> Option<u32> {
        scan::<MIB_TCP6ROW_OWNER_PID>(
            // SAFETY: `buf`/`size` describe a writable buffer of `*size` bytes.
            |buf, size| unsafe {
                GetExtendedTcpTable(
                    buf,
                    size,
                    0,
                    u32::from(AF_INET6),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            },
            offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
            |row| {
                let hit = port(row.dwLocalPort) == local.port()
                    && port(row.dwRemotePort) == remote.port()
                    && ip_matches(
                        IpAddr::V6(*local.ip()),
                        IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                    )
                    && Ipv6Addr::from(row.ucRemoteAddr) == *remote.ip();
                if hit { owner(row.dwOwningPid) } else { None }
            },
        )
    }

    pub(super) fn udp4_owner(local_port: u16) -> Option<u32> {
        scan::<MIB_UDPROW_OWNER_PID>(
            // SAFETY: `buf`/`size` describe a writable buffer of `*size` bytes.
            |buf, size| unsafe {
                GetExtendedUdpTable(buf, size, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0)
            },
            offset_of!(MIB_UDPTABLE_OWNER_PID, table),
            |row| {
                if port(row.dwLocalPort) == local_port {
                    owner(row.dwOwningPid)
                } else {
                    None
                }
            },
        )
    }

    /// `dual_stack_only`: only match sockets that can receive IPv4 traffic.
    pub(super) fn udp6_owner(local_port: u16, dual_stack_only: bool) -> Option<u32> {
        scan::<MIB_UDP6ROW_OWNER_PID>(
            // SAFETY: `buf`/`size` describe a writable buffer of `*size` bytes.
            |buf, size| unsafe {
                GetExtendedUdpTable(buf, size, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0)
            },
            offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
            |row| {
                let hit = port(row.dwLocalPort) == local_port
                    && (!dual_stack_only || dual_stack_bind(Ipv6Addr::from(row.ucLocalAddr)));
                if hit { owner(row.dwOwningPid) } else { None }
            },
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rows_clamps_count_to_buffer() {
            // Claims 1000 rows but only carries two complete ones (+ junk).
            let mut bytes = 1000u32.to_ne_bytes().to_vec();
            for pid in [7u32, 9] {
                for field in [0u32, 0, 0, 0, 0, pid] {
                    bytes.extend_from_slice(&field.to_ne_bytes());
                }
            }
            bytes.extend_from_slice(&[1, 2, 3]);
            let pids: Vec<u32> = rows::<MIB_TCPROW_OWNER_PID>(&bytes, 4)
                .map(|r| r.dwOwningPid)
                .collect();
            assert_eq!(pids, [7, 9]);
            assert_eq!(rows::<MIB_TCPROW_OWNER_PID>(&[], 4).count(), 0);
            assert_eq!(rows::<MIB_TCPROW_OWNER_PID>(&[5, 0, 0, 0], 4).count(), 0);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::net::{SocketAddrV4, SocketAddrV6};

    pub(super) fn tcp4_owner(_local: SocketAddrV4, _remote: SocketAddrV4) -> Option<u32> {
        None
    }
    pub(super) fn tcp6_owner(_local: SocketAddrV6, _remote: SocketAddrV6) -> Option<u32> {
        None
    }
    pub(super) fn udp4_owner(_local_port: u16) -> Option<u32> {
        None
    }
    pub(super) fn udp6_owner(_local_port: u16, _dual_stack_only: bool) -> Option<u32> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_table_fields() {
        // Port 443 in network order occupies the low 16 bits in memory.
        let raw = u32::from_ne_bytes([0x01, 0xBB, 0, 0]);
        assert_eq!(port(raw), 443);
        let addr = u32::from_ne_bytes([127, 0, 0, 1]);
        assert_eq!(ipv4(addr), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn canonicalizes_mapped_addresses() {
        let v6: SocketAddr = "[::ffff:1.2.3.4]:80".parse().unwrap();
        assert_eq!(canonical(v6), "1.2.3.4:80".parse::<SocketAddr>().unwrap());
        let plain: SocketAddr = "[::1]:80".parse().unwrap();
        assert_eq!(canonical(plain), plain);
        assert!(dual_stack_bind(Ipv6Addr::UNSPECIFIED));
        assert!(dual_stack_bind(Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped()));
        assert!(!dual_stack_bind(Ipv6Addr::LOCALHOST));
    }

    #[test]
    fn mismatched_families_have_no_owner() {
        let v4: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let v6: SocketAddr = "[::1]:1".parse().unwrap();
        assert_eq!(tcp_owner(v4, v6), None);
    }

    #[cfg(windows)]
    #[test]
    fn finds_owner_of_local_tcp_connection_v4() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let me = std::process::id();

        let (local, remote) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
        assert_eq!(tcp_owner(local, remote), Some(me));
        // The accepted side is a separate connection row.
        assert_eq!(
            tcp_owner(server.local_addr().unwrap(), server.peer_addr().unwrap()),
            Some(me)
        );
        // Mapped form and wildcard local address resolve the same row.
        let mapped_local = SocketAddr::V6(match local {
            SocketAddr::V4(v4) => mapped(v4),
            SocketAddr::V6(v6) => v6,
        });
        let mapped_remote = SocketAddr::V6(match remote {
            SocketAddr::V4(v4) => mapped(v4),
            SocketAddr::V6(v6) => v6,
        });
        assert_eq!(tcp_owner(mapped_local, mapped_remote), Some(me));
        let wildcard = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local.port());
        assert_eq!(tcp_owner(wildcard, remote), Some(me));
        // Wrong remote port: no match.
        let wrong = SocketAddr::new(remote.ip(), remote.port().wrapping_add(1));
        assert_eq!(tcp_owner(local, wrong), None);
    }

    #[cfg(windows)]
    #[test]
    fn finds_owner_of_local_tcp_connection_v6() {
        use std::net::{TcpListener, TcpStream};
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            eprintln!("IPv6 loopback unavailable; skipping");
            return;
        };
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        assert_eq!(
            tcp_owner(client.local_addr().unwrap(), client.peer_addr().unwrap()),
            Some(std::process::id())
        );
    }

    #[cfg(windows)]
    #[test]
    fn finds_owner_of_bound_udp_socket() {
        use std::net::UdpSocket;
        let me = std::process::id();
        let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(udp_owner(v4.local_addr().unwrap().port(), false), Some(me));
        if let Ok(v6) = UdpSocket::bind("[::1]:0") {
            assert_eq!(udp_owner(v6.local_addr().unwrap().port(), true), Some(me));
        }
    }

    #[cfg(windows)]
    #[test]
    fn closed_udp_port_has_no_owner() {
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // The socket is closed; someone else grabbing the port right now is
        // possible but vanishingly unlikely.
        assert_ne!(udp_owner(port, false), Some(std::process::id()));
    }

    #[cfg(not(windows))]
    #[test]
    fn lookups_are_none_off_windows() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert_eq!(tcp_owner(a, a), None);
        assert_eq!(udp_owner(1, false), None);
    }
}
