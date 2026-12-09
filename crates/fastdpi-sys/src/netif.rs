//! Network interface lookups (IP Helper `GetIfEntry2`, `GetIpForwardTable2`,
//! `GetAdaptersAddresses`).

use std::net::IpAddr;

/// `IF_TYPE_PROP_VIRTUAL` (ipifcons.h): the type every Wintun adapter
/// (WireGuard, Tailscale, Mullvad, NordLynx and other WireGuard clients),
/// OpenVPN's TAP-Windows6 and Data Channel Offload adapters and other
/// virtual VPN adapters register with (`*IfType = 53` in their INF files).
pub const IF_TYPE_PROP_VIRTUAL: u32 = 53;
/// `IF_TYPE_TUNNEL`: IP-in-IP tunnels (IP-HTTPS for DirectAccess, Teredo,
/// 6to4, ISATAP).
pub const IF_TYPE_TUNNEL: u32 = 131;

/// Whether an interface of type `if_type` is a tunnel.
///
/// `IF_TYPE_PPP` (23) is not one here: Windows' own VPN client (IKEv2,
/// SSTP, L2TP, PPTP) uses PPP links, but so does PPPoE dial-up from a modem
/// in bridge mode, which is the line to the ISP itself. Hyper-V, VirtualBox
/// and VMware adapters are Ethernet (6) and are not tunnels either.
pub fn is_tunnel_type(if_type: u32) -> bool {
    matches!(if_type, IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL)
}

/// Whether the interface with index `if_index` (WinDivert's `IfIdx`) is a
/// tunnel (see [`is_tunnel_type`]). None when it cannot be looked up, and
/// on other platforms.
pub fn is_tunnel(if_index: u32) -> Option<bool> {
    imp::if_type(if_index).map(is_tunnel_type)
}

/// The next hops of the default routes (`0.0.0.0/0`, `::/0`) through the
/// interface with index `if_index`: its gateways, such as the home router.
/// None when the routing table cannot be read, and on other platforms.
pub fn default_gateways(if_index: u32) -> Option<Vec<IpAddr>> {
    imp::default_gateways(if_index)
}

/// A network adapter that is up, with the DNS servers Windows asks through
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    /// Interface index (WinDivert's `IfIdx`).
    pub index: u32,
    /// The name Windows shows ("Wi-Fi", "Ethernet 2").
    pub name: String,
    /// `ifType` (see [`is_tunnel_type`]).
    pub if_type: u32,
    pub dns_servers: Vec<IpAddr>,
}

/// The adapters that are up, with their DNS servers. Empty when they cannot
/// be listed, and on other platforms.
pub fn adapters() -> Vec<Adapter> {
    imp::adapters()
}

#[cfg(windows)]
mod imp {
    use super::Adapter;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses,
        GetIfEntry2, GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    };

    /// The `ifType` of an interface.
    pub(super) fn if_type(if_index: u32) -> Option<u32> {
        if if_index == 0 {
            return None;
        }
        // SAFETY: MIB_IF_ROW2 is a plain C struct; all zeroes is a valid value.
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        // With InterfaceLuid zero, GetIfEntry2 looks the row up by index.
        row.InterfaceIndex = if_index;
        // SAFETY: `row` is a valid, writable MIB_IF_ROW2 for the call to fill.
        let status = unsafe { GetIfEntry2(&mut row) };
        (status == NO_ERROR).then_some(row.Type)
    }

    pub(super) fn default_gateways(if_index: u32) -> Option<Vec<IpAddr>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: on success `table` points to a table the call allocated,
        // freed below with FreeMibTable.
        if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) } != NO_ERROR || table.is_null() {
            return None;
        }
        // SAFETY: the table holds NumEntries rows from `Table` on.
        let rows = unsafe {
            let count = (*table).NumEntries as usize;
            std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(), count)
        };
        let gateways = rows
            .iter()
            .filter(|row| row.InterfaceIndex == if_index && row.DestinationPrefix.PrefixLength == 0)
            .filter_map(|row| inet_address(&row.NextHop))
            .filter(|ip| !ip.is_unspecified())
            .collect();
        // SAFETY: `table` came from GetIpForwardTable2 and is freed once.
        unsafe { FreeMibTable(table.cast()) };
        Some(gateways)
    }

    /// The address of a SOCKADDR_INET.
    fn inet_address(address: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: si_family says which member of the union is set.
        unsafe {
            match address.si_family {
                AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(address.Ipv4.sin_addr.S_un.S_addr)))),
                AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte))),
                _ => None,
            }
        }
    }

    /// The address of a SOCKADDR of `len` bytes.
    ///
    /// # Safety
    /// `address` is null or points to `len` readable bytes.
    unsafe fn socket_address(address: *const SOCKADDR, len: i32) -> Option<IpAddr> {
        if address.is_null() {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        // SAFETY: the caller vouches for `len` bytes; the family field comes
        // first and each cast is checked against the size of its struct.
        unsafe {
            match (*address).sa_family {
                AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                    let v4 = address.cast::<SOCKADDR_IN>().read_unaligned();
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr))))
                }
                AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                    let v6 = address.cast::<SOCKADDR_IN6>().read_unaligned();
                    Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
                }
                _ => None,
            }
        }
    }

    pub(super) fn adapters() -> Vec<Adapter> {
        let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        // u64 words: the list is made of structs aligned to 8 bytes.
        let mut buffer: Vec<u64> = vec![0; 2048];
        let mut status = ERROR_BUFFER_OVERFLOW;
        for _ in 0..4 {
            let mut size = u32::try_from(buffer.len() * 8).unwrap_or(u32::MAX);
            // SAFETY: `buffer` has `size` writable bytes, aligned for the
            // list the call writes there.
            status = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    std::ptr::null(),
                    buffer.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if status != ERROR_BUFFER_OVERFLOW {
                break;
            }
            buffer = vec![0; (size as usize).div_ceil(8)];
        }
        if status != NO_ERROR {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !next.is_null() {
            // SAFETY: a node of the list the call wrote into `buffer`, which
            // outlives this loop; its links point into the same buffer.
            let adapter = unsafe { &*next };
            next = adapter.Next;
            if adapter.OperStatus != IfOperStatusUp {
                continue;
            }
            let mut dns_servers = Vec::new();
            let mut server = adapter.FirstDnsServerAddress;
            while !server.is_null() {
                // SAFETY: as above.
                let entry = unsafe { &*server };
                // SAFETY: the call wrote a socket address of that length.
                let address = unsafe { socket_address(entry.Address.lpSockaddr, entry.Address.iSockaddrLength) };
                dns_servers.extend(address);
                server = entry.Next;
            }
            // SAFETY: IfIndex is the first member of the union's struct.
            let v4_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let index = if v4_index != 0 { v4_index } else { adapter.Ipv6IfIndex };
            out.push(Adapter { index, name: wide(adapter.FriendlyName), if_type: adapter.IfType, dns_servers });
        }
        out
    }

    /// A NUL-terminated UTF-16 string, or "" for null.
    fn wide(text: *const u16) -> String {
        if text.is_null() {
            return String::new();
        }
        // SAFETY: a NUL-terminated string the call wrote.
        let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
        // SAFETY: `len` units before the NUL are readable.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Adapter;
    use std::net::IpAddr;

    pub(super) fn if_type(_if_index: u32) -> Option<u32> {
        None
    }

    pub(super) fn default_gateways(_if_index: u32) -> Option<Vec<IpAddr>> {
        None
    }

    pub(super) fn adapters() -> Vec<Adapter> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_types() {
        assert!(is_tunnel_type(IF_TYPE_PROP_VIRTUAL) && is_tunnel_type(IF_TYPE_TUNNEL));
        // Ethernet, PPP, loopback, Wi-Fi, mobile broadband.
        for other in [6, 23, 24, 71, 243] {
            assert!(!is_tunnel_type(other), "{other}");
        }
    }

    #[test]
    fn lookups_need_a_real_interface() {
        assert_eq!(is_tunnel(0), None);
        assert_eq!(is_tunnel(u32::MAX), None);
        // Index 1 is the loopback pseudo-interface on Windows.
        assert_ne!(is_tunnel(1), Some(true));
    }

    #[test]
    #[cfg(windows)]
    fn gateways_and_adapters_can_be_read() {
        // No default route goes through the loopback pseudo-interface.
        assert_eq!(default_gateways(1), Some(vec![]));
        assert_eq!(default_gateways(u32::MAX), Some(vec![]));
        for adapter in adapters() {
            assert_ne!(adapter.index, 0, "{adapter:?}");
            let gateways = default_gateways(adapter.index).unwrap();
            assert!(gateways.iter().all(|ip| !ip.is_unspecified()), "{gateways:?}");
        }
    }
}
