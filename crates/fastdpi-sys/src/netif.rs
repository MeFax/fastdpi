//! Network interface lookups (IP Helper `GetIfEntry2`, `GetIpForwardTable2`,
//! `GetIpNetTable2`, `GetAdaptersAddresses`).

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

/// The way out of a network through one interface: the routers the
/// routing and neighbor tables name for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gateways {
    /// The next hops of its default routes (`0.0.0.0/0`, `::/0`), such as
    /// the home router at 192.168.1.1.
    pub default_routes: Vec<IpAddr>,
    /// Its IPv6 link-local neighbors marked as routers: they sent a Router
    /// Advertisement, or a Neighbor Advertisement with the router flag. A
    /// home router without IPv6 from the ISP still announces itself at
    /// `fe80::1` (often as the DNS server) with no IPv6 default route.
    pub link_local_routers: Vec<IpAddr>,
}

impl Gateways {
    /// Whether `ip` is the gateway of this network: the next hop of one of
    /// its default routes or, when it has a default route at all, one of its
    /// link-local IPv6 routers. A link-local router of a network without a
    /// default route leads nowhere and is not its gateway.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.default_routes.contains(&ip)
            || (!self.default_routes.is_empty()
                && matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
                && self.link_local_routers.contains(&ip))
    }
}

/// The gateways of the interface with index `if_index` (see [`Gateways`]).
/// A tunnel adapter (see [`is_tunnel`]) has no link-local routers here. None
/// when the routing table cannot be read, and on other platforms.
pub fn gateways(if_index: u32) -> Option<Gateways> {
    let default_routes = imp::default_gateways(if_index)?;
    let link_local_routers = if default_routes.is_empty() || is_tunnel(if_index) != Some(false) {
        Vec::new()
    } else {
        // A neighbor table that cannot be read names no router: the default
        // routes still count.
        imp::link_local_routers(if_index).unwrap_or_default()
    };
    Some(Gateways { default_routes, link_local_routers })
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
        GetIfEntry2, GetIpForwardTable2, GetIpNetTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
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

    /// `IsRouter`, the first bit of MIB_IPNET_ROW2's flags (netioapi.h).
    const NEIGHBOR_IS_ROUTER: u8 = 1;

    /// The IPv6 link-local neighbors of the interface that are routers.
    pub(super) fn link_local_routers(if_index: u32) -> Option<Vec<IpAddr>> {
        let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        // SAFETY: on success `table` points to a table the call allocated,
        // freed below with FreeMibTable.
        if unsafe { GetIpNetTable2(AF_INET6, &mut table) } != NO_ERROR || table.is_null() {
            return None;
        }
        // SAFETY: the table holds NumEntries rows from `Table` on.
        let rows = unsafe {
            let count = (*table).NumEntries as usize;
            std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_IPNET_ROW2>(), count)
        };
        let routers = rows
            .iter()
            // SAFETY: both members of the union are the same byte.
            .filter(|row| row.InterfaceIndex == if_index && unsafe { row.Anonymous.Flags } & NEIGHBOR_IS_ROUTER != 0)
            .filter_map(|row| inet_address(&row.Address))
            .filter(|ip| matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()))
            .collect();
        // SAFETY: `table` came from GetIpNetTable2 and is freed once.
        unsafe { FreeMibTable(table.cast()) };
        Some(routers)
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

    pub(super) fn link_local_routers(_if_index: u32) -> Option<Vec<IpAddr>> {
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
        assert_eq!(gateways(1), Some(Gateways::default()));
        assert_eq!(gateways(u32::MAX), Some(Gateways::default()));
        for adapter in adapters() {
            assert_ne!(adapter.index, 0, "{adapter:?}");
            let gateways = gateways(adapter.index).unwrap();
            assert!(gateways.default_routes.iter().all(|ip| !ip.is_unspecified()), "{gateways:?}");
            let link_local = |ip: &IpAddr| matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
            assert!(gateways.link_local_routers.iter().all(link_local), "{gateways:?}");
            if gateways.default_routes.is_empty() || is_tunnel_type(adapter.if_type) {
                assert!(gateways.link_local_routers.is_empty(), "{adapter:?}: {gateways:?}");
            }
        }
    }

    #[test]
    fn link_local_routers_are_gateways_of_a_network_with_a_way_out() {
        let ips = |list: &[&str]| list.iter().map(|ip| ip.parse().unwrap()).collect::<Vec<IpAddr>>();
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        // A home router without IPv6 from the ISP: an IPv4 default route,
        // and fe80::1 announcing itself with no IPv6 default route.
        let home = Gateways { default_routes: ips(&["192.168.1.1"]), link_local_routers: ips(&["fe80::1"]) };
        for gateway in ["192.168.1.1", "::ffff:192.168.1.1", "fe80::1"] {
            assert!(home.contains(ip(gateway)), "{gateway}");
        }
        // A Pi-hole or another host on the link: not a router.
        for other in ["fe80::2", "192.168.1.2", "fd00::1", "fe80::1:1"] {
            assert!(!home.contains(ip(other)), "{other}");
        }
        // An IPv6 default route names its gateway itself.
        let v6 = Gateways { default_routes: ips(&["fe80::1"]), link_local_routers: vec![] };
        assert!(v6.contains(ip("fe80::1")) && !v6.contains(ip("fe80::2")));
        // A network without a default route has no gateway.
        let isolated = Gateways { default_routes: vec![], link_local_routers: ips(&["fe80::1"]) };
        assert!(!isolated.contains(ip("fe80::1")));
        // Only link-local routers count: a unique-local address is not one.
        let ula = Gateways { default_routes: ips(&["192.168.1.1"]), link_local_routers: ips(&["fd00::1"]) };
        assert!(!ula.contains(ip("fd00::1")));
    }
}
