//! Socket owner lookup through the IP Helper API (fallback for when the
//! WinDivert socket layer did not report a connection in time).
//!
//! Each call snapshots the whole system table, so this is meant for cache
//! misses, not for every packet.

use std::net::SocketAddr;

/// Owning PID of a TCP connection (GetExtendedTcpTable /
/// TCP_TABLE_OWNER_PID_CONNECTIONS, IPv4 or IPv6 by `local`'s family).
///
/// IPv4-mapped IPv6 addresses are looked up in the IPv4 table; mixed
/// families yield `None`.
pub fn tcp_owner(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    let local = SocketAddr::new(local.ip().to_canonical(), local.port());
    let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
    if local.is_ipv4() != remote.is_ipv4() {
        return None;
    }
    imp::tcp_owner(local, remote)
}

/// Owning PID of a UDP socket bound to `local_port` (GetExtendedUdpTable /
/// UDP_TABLE_OWNER_PID); `ipv6` selects the table.
pub fn udp_owner(local_port: u16, ipv6: bool) -> Option<u32> {
    imp::udp_owner(local_port, ipv6)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    pub(super) fn tcp_owner(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
        match (local, remote) {
            (SocketAddr::V4(local), SocketAddr::V4(remote)) => {
                let table = tcp_table(u32::from(AF_INET))?;
                rows::<MIB_TCPROW_OWNER_PID>(&table, std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table))
                    .find(|row| {
                        Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()) == *local.ip()
                            && port(row.dwLocalPort) == local.port()
                            && Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()) == *remote.ip()
                            && port(row.dwRemotePort) == remote.port()
                    })
                    .map(|row| row.dwOwningPid)
            }
            (SocketAddr::V6(local), SocketAddr::V6(remote)) => {
                let table = tcp_table(u32::from(AF_INET6))?;
                rows::<MIB_TCP6ROW_OWNER_PID>(&table, std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table))
                    .find(|row| {
                        Ipv6Addr::from(row.ucLocalAddr) == *local.ip()
                            && port(row.dwLocalPort) == local.port()
                            && Ipv6Addr::from(row.ucRemoteAddr) == *remote.ip()
                            && port(row.dwRemotePort) == remote.port()
                    })
                    .map(|row| row.dwOwningPid)
            }
            _ => None,
        }
    }

    pub(super) fn udp_owner(local_port: u16, ipv6: bool) -> Option<u32> {
        let family = u32::from(if ipv6 { AF_INET6 } else { AF_INET });
        let table = fetch(|buf, size| {
            // SAFETY: `buf` is null with `*size == 0` or points to `*size`
            // writable bytes (see `fetch`).
            unsafe { GetExtendedUdpTable(buf, size, FALSE, family, UDP_TABLE_OWNER_PID, 0) }
        })?;
        if ipv6 {
            rows::<MIB_UDP6ROW_OWNER_PID>(&table, std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table))
                .find(|row| port(row.dwLocalPort) == local_port)
                .map(|row| row.dwOwningPid)
        } else {
            rows::<MIB_UDPROW_OWNER_PID>(&table, std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table))
                .find(|row| port(row.dwLocalPort) == local_port)
                .map(|row| row.dwOwningPid)
        }
    }

    fn tcp_table(family: u32) -> Option<Vec<u32>> {
        fetch(|buf, size| {
            // SAFETY: `buf` is null with `*size == 0` or points to `*size`
            // writable bytes (see `fetch`).
            unsafe { GetExtendedTcpTable(buf, size, FALSE, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) }
        })
    }

    /// Runs a size-probing IP Helper call until the buffer is large enough.
    /// The buffer is `u32`-typed because every MIB table is 4-byte aligned.
    fn fetch(call: impl Fn(*mut c_void, &mut u32) -> u32) -> Option<Vec<u32>> {
        let mut buf: Vec<u32> = Vec::new();
        // Connections come and go between the probe and the real call.
        for _ in 0..4 {
            let mut size = u32::try_from(buf.len() * 4).ok()?;
            let ptr = if buf.is_empty() { ptr::null_mut() } else { buf.as_mut_ptr().cast() };
            match call(ptr, &mut size) {
                NO_ERROR => return Some(buf),
                ERROR_INSUFFICIENT_BUFFER => buf = vec![0; (size as usize).div_ceil(4) + 256],
                _ => return None,
            }
        }
        None
    }

    /// Rows of a `MIB_*TABLE_OWNER_PID` table: a `u32` count followed by
    /// rows starting at `offset`. Never reads past the buffer, whatever the
    /// count says.
    fn rows<T: Copy>(table: &[u32], offset: usize) -> impl Iterator<Item = T> + '_ {
        let bytes = size_of_val(table);
        let count = table.first().map_or(0, |&n| n as usize);
        let fits = bytes.saturating_sub(offset) / size_of::<T>();
        (0..count.min(fits)).map(move |i| {
            // SAFETY: row `i` lies within the buffer (bounded by `fits`
            // above); `read_unaligned` places no alignment requirement and
            // `T` is a plain C struct valid for any bit pattern.
            unsafe { ptr::read_unaligned(table.as_ptr().cast::<u8>().add(offset + i * size_of::<T>()).cast::<T>()) }
        })
    }

    /// Ports are stored in network byte order in the low 16 bits.
    fn port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn port_is_network_order() {
            assert_eq!(port(u32::from(u16::to_be(443))), 443);
        }

        #[test]
        fn rows_are_bounded_by_the_buffer() {
            // Claims 5 rows of 3 words but only holds 2.
            let table = [5, 1, 2, 3, 4, 5, 6];
            let found: Vec<MIB_UDPROW_OWNER_PID> = rows(&table, 4).collect();
            assert_eq!(found.len(), 2);
            assert_eq!(found[1].dwOwningPid, 6);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::net::SocketAddr;

    pub(super) fn tcp_owner(_: SocketAddr, _: SocketAddr) -> Option<u32> {
        None
    }

    pub(super) fn udp_owner(_: u16, _: bool) -> Option<u32> {
        None
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn check_tcp(bind: &str) {
        let Ok(listener) = TcpListener::bind(bind) else {
            return; // family not available on this machine
        };
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let me = Some(std::process::id());
        assert_eq!(tcp_owner(client.local_addr().unwrap(), client.peer_addr().unwrap()), me);
        assert_eq!(tcp_owner(server.local_addr().unwrap(), server.peer_addr().unwrap()), me);
        let mut bogus = client.peer_addr().unwrap();
        bogus.set_port(1);
        assert_eq!(tcp_owner(client.local_addr().unwrap(), bogus), None);
    }

    #[test]
    fn finds_own_tcp_connection_v4() {
        check_tcp("127.0.0.1:0");
    }

    #[test]
    fn finds_own_tcp_connection_v6() {
        check_tcp("[::1]:0");
    }

    #[test]
    fn mapped_addresses_use_the_v4_table() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let map = |addr: SocketAddr| match addr {
            SocketAddr::V4(v4) => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
            v6 => v6,
        };
        let owner = tcp_owner(map(client.local_addr().unwrap()), map(client.peer_addr().unwrap()));
        assert_eq!(owner, Some(std::process::id()));
    }

    #[test]
    fn mixed_families_are_rejected() {
        let v4: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let v6: SocketAddr = "[::1]:1000".parse().unwrap();
        assert_eq!(tcp_owner(v4, v6), None);
    }

    #[test]
    fn finds_own_udp_socket() {
        let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(udp_owner(v4.local_addr().unwrap().port(), false), Some(std::process::id()));
        if let Ok(v6) = UdpSocket::bind("[::1]:0") {
            assert_eq!(udp_owner(v6.local_addr().unwrap().port(), true), Some(std::process::id()));
        }
    }
}
