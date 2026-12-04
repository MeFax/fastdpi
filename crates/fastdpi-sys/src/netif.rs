//! Network interface lookups (IP Helper `GetIfEntry2`).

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

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};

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
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn if_type(_if_index: u32) -> Option<u32> {
        None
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
}
