#![no_std]

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct HttpPacketMetadata {
    // Ethernet
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],

    // IP
    pub src_ip: u32,
    pub dst_ip: u32,

    // TCP
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_seq: u32,
    pub tcp_ack: u32,

    // Payload info
    pub payload_offset: u16,
    pub payload_len: u16,
}