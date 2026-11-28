//! Socket owner lookup through the IP Helper API (fallback for when the
//! WinDivert socket layer did not report a connection in time).

use std::net::SocketAddr;

/// Owning PID of a TCP connection (GetExtendedTcpTable /
/// TCP_TABLE_OWNER_PID_CONNECTIONS, IPv4 or IPv6 by `local`'s family).
pub fn tcp_owner(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    let _ = (local, remote);
    todo!("fastdpi-sys: netstat::tcp_owner")
}

/// Owning PID of a UDP socket bound to `local_port` (GetExtendedUdpTable /
/// UDP_TABLE_OWNER_PID); `ipv6` selects the table.
pub fn udp_owner(local_port: u16, ipv6: bool) -> Option<u32> {
    let _ = (local_port, ipv6);
    todo!("fastdpi-sys: netstat::udp_owner")
}
