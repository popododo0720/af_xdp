#![no_std]
#![no_main]

use xdptest_common::HttpPacketMetadata;

use core::mem;

use aya_ebpf::{
    bindings::xdp_action, 
    macros::{map, xdp},
    maps::{HashMap, XskMap}, 
    programs::XdpContext,
    helpers::bpf_xdp_adjust_meta,
};
use aya_log_ebpf::info;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
    vlan::VlanHdr,
};


// 차단할 IP
#[map]
static BLOCKLIST: HashMap<u32, u32> = HashMap::<u32, u32>::with_max_entries(1024, 0);

#[map]
static XSKS_MAP: XskMap = XskMap::with_max_entries(64, 0);

#[xdp]
pub fn xdptest(ctx: XdpContext) -> u32 {
    match try_xdptest(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    
    if start + offset + len > end {
        return Err(());
    }

    Ok((start + offset) as *const T)
}

// XSK MAP redirect 
#[inline(always)]
fn redirect_to_xsk(queue_id: u32) -> u32 {
    match XSKS_MAP.redirect(queue_id, xdp_action::XDP_REDIRECT as u64) {
        Ok(_) => xdp_action::XDP_REDIRECT,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

// http check 
#[inline(always)]
fn is_http_port(port: u16) -> bool {
    port == 80 || port == 443 
}

fn block_ip(address: u32) -> bool {
    unsafe { BLOCKLIST.get(&address).is_some() }
}

fn try_xdptest(ctx: XdpContext) -> Result<u32, ()> {
    let mut offset = 0;

    // L2
    let ethhdr: *const EthHdr = ptr_at(&ctx, offset)?;
    offset += EthHdr::LEN;
    let src_mac = unsafe { (*ethhdr).src_addr };
    let dst_mac = unsafe { (*ethhdr).dst_addr };

    // VLAN 태그 처리
    let mut ether_type = match unsafe { (*ethhdr).ether_type() } {
        Ok(et) => et,
        Err(_) => return Ok(xdp_action::XDP_PASS),
    };

    if ether_type == EtherType::Ieee8021q {
        let vlanhdr: *const VlanHdr = ptr_at(&ctx, offset)?;
        offset += mem::size_of::<VlanHdr>();
        ether_type = unsafe { (*vlanhdr).eth_type };
    }

    // ipv4 check
    if ether_type != EtherType::Ipv4 {
        return Ok(xdp_action::XDP_PASS)
    }

    // L3
    let ipv4hdr: *const Ipv4Hdr = ptr_at(&ctx, offset)?;
    let src_ip = u32::from_be_bytes(unsafe { (*ipv4hdr).src_addr });
    let dst_ip = u32::from_be_bytes(unsafe { (*ipv4hdr).dst_addr });

    // src만 체크 (미러 서버에서 나가는 패킷)
    let is_blocked = block_ip(src_ip);

    if !is_blocked {
        return Ok(xdp_action::XDP_PASS);
    }

    // tcp only
    let protocol = unsafe { (*ipv4hdr).proto };
    if protocol != IpProto::Tcp {
        return Ok(xdp_action::XDP_PASS);
    }

    // IP 헤더 첫 바이트 직접 읽기 (version + ihl) - ipv4hdr 포인터 재사용
    let version_ihl_ptr = ipv4hdr as *const u8;
    let version_ihl = unsafe { *version_ihl_ptr };
    let ihl = (version_ihl & 0x0F) as usize;  // 하위 4비트만 추출
    let ip_hdr_len = ihl * 4;

    offset += ip_hdr_len;

    let packet_len = ctx.data_end() - ctx.data();

    // TCP 헤더 공간 확인 - 부족하면 PASS (SYN/ACK 등 작은 패킷)
    if offset + 20 > packet_len {
        return Ok(xdp_action::XDP_PASS);
    }

    // parse tcp header
    let tcphdr: *const TcpHdr = ptr_at(&ctx, offset)?;
    let src_port = u16::from_be_bytes(unsafe { (*tcphdr).source });
    let dst_port = u16::from_be_bytes(unsafe { (*tcphdr).dest });

    // check http port
    if is_http_port(src_port) || is_http_port(dst_port) {
        info!(&ctx, "Blocked HTTP: {:i}:{} -> {:i}:{}", src_ip, src_port, dst_ip, dst_port);

        // bpf_xdp_adjust_meta() 호출 전에 TCP 데이터를 미리 읽어야 함
        let tcp_seq = u32::from_be_bytes(unsafe { (*tcphdr).seq });
        let tcp_ack = u32::from_be_bytes(unsafe { (*tcphdr).ack_seq });
        let payload_offset = offset as u16;

        // for metadata
        let meta_size = mem::size_of::<HttpPacketMetadata>() as i32;
        unsafe {
            if bpf_xdp_adjust_meta(ctx.ctx, -meta_size) != 0 {
                info!(&ctx, "Failed to adjust metadata");
                return Err(());
            }
        }

        // create metadata struct
        let metadata = HttpPacketMetadata {
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            tcp_seq,
            tcp_ack,
            payload_offset,
            payload_len: 0,
        };

        // write metadata
        let meta_start = ctx.metadata();
        let meta_end = ctx.data();
        let meta_ptr = meta_start as *mut HttpPacketMetadata;

        // bound check
        if meta_start + mem::size_of::<HttpPacketMetadata>() > meta_end {
            info!(&ctx, "Metadata area too small");
            return Err(());
        }

        unsafe {
            core::ptr::write_unaligned(meta_ptr, metadata);
        };

        return Ok(redirect_to_xsk(0));
    }

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
