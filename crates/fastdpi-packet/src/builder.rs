//! Builders for synthetic packets (tests, probes, injected packets).

use crate::{Packet, TcpFlags};
use std::net::SocketAddr;

/// Builds a TCP/IP packet from scratch. Address families of `src` and `dst`
/// must match (IPv4 or IPv6); the result has valid checksums.
#[derive(Debug, Clone)]
pub struct TcpPacketBuilder {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub ttl: u8,
    pub ip_id: u16,
    /// Raw TCP options (padded to a multiple of 4 by the builder).
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
}

impl TcpPacketBuilder {
    /// Defaults: seq/ack 0, flags ACK|PSH, window 64240, ttl 64, ip_id 1,
    /// no options, empty payload.
    pub fn new(src: SocketAddr, dst: SocketAddr) -> Self {
        Self {
            src,
            dst,
            seq: 0,
            ack: 0,
            flags: TcpFlags(TcpFlags::ACK | TcpFlags::PSH),
            window: 64240,
            ttl: 64,
            ip_id: 1,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }
    pub fn seq(mut self, v: u32) -> Self {
        self.seq = v;
        self
    }
    pub fn ack(mut self, v: u32) -> Self {
        self.ack = v;
        self
    }
    pub fn flags(mut self, v: TcpFlags) -> Self {
        self.flags = v;
        self
    }
    pub fn window(mut self, v: u16) -> Self {
        self.window = v;
        self
    }
    pub fn ttl(mut self, v: u8) -> Self {
        self.ttl = v;
        self
    }
    pub fn ip_id(mut self, v: u16) -> Self {
        self.ip_id = v;
        self
    }
    pub fn options(mut self, v: Vec<u8>) -> Self {
        self.options = v;
        self
    }
    pub fn payload(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.payload = v.into();
        self
    }
    /// Panics if the address families differ or options exceed 40 bytes.
    pub fn build(&self) -> Packet {
        todo!("fastdpi-packet: TcpPacketBuilder::build")
    }
}

/// Builds a UDP/IP packet from scratch (valid checksums).
#[derive(Debug, Clone)]
pub struct UdpPacketBuilder {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub ttl: u8,
    pub ip_id: u16,
    pub payload: Vec<u8>,
}

impl UdpPacketBuilder {
    pub fn new(src: SocketAddr, dst: SocketAddr) -> Self {
        Self { src, dst, ttl: 64, ip_id: 1, payload: Vec::new() }
    }
    pub fn ttl(mut self, v: u8) -> Self {
        self.ttl = v;
        self
    }
    pub fn ip_id(mut self, v: u16) -> Self {
        self.ip_id = v;
        self
    }
    pub fn payload(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.payload = v.into();
        self
    }
    /// Panics if the address families differ.
    pub fn build(&self) -> Packet {
        todo!("fastdpi-packet: UdpPacketBuilder::build")
    }
}
