use xdptest_common::HttpPacketMetadata;

use anyhow::Context as _;
use aya::{
    maps::{HashMap, XskMap},
    programs::{Xdp, XdpFlags},
};
use xsk_rs::{
    Socket,
    Umem,
    config::{LibxdpFlags, SocketConfigBuilder, UmemConfig},
};
use clap::Parser;
use log::{debug, info, warn};
use tokio::signal;
use std::net::Ipv4Addr;
use std::os::unix::io::AsRawFd;
use std::num::NonZeroU32;
use network_types::{
    eth::{EthHdr},
    ip::{Ipv4Hdr, IpProto},
    tcp::TcpHdr,
};
use std::mem;
use std::time::Duration;
use std::io::Write;

// 
const SINKHOLE_IP: &str = "192.168.0.224";

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "enp10s0")]
    iface: String,

    #[clap(short = 't', long, default_value = "enp5s0")]
    tx_iface: String,
}

// AF_XDP socket create
fn create_af_xdp_socket(iface: &str) -> anyhow::Result<(
    xsk_rs::TxQueue,
    xsk_rs::RxQueue,
    xsk_rs::Umem,
    Vec<xsk_rs::FrameDesc>,
    i32, // socket FD
)> {
    // UMEM setting - Packet buffer memory
    let umem_config = UmemConfig::default();
    let frame_count = NonZeroU32::new(4096).unwrap();
    let (umem, descriptors) = Umem::new(umem_config, frame_count, false)?;

    // socket setting
    let socket_config = SocketConfigBuilder::default()
        .libxdp_flags(LibxdpFlags::XSK_LIBXDP_FLAGS_INHIBIT_PROG_LOAD)
        .build();

    let interface_name = iface.parse()?;
    let (tx_queue, rx_queue, _queues_opt) = unsafe {
        Socket::new(
            socket_config,
            &umem,
            &interface_name,
            0,
        )?
    };

    // extract fd
    let fd = tx_queue.fd().as_raw_fd();

    Ok((tx_queue, rx_queue, umem, descriptors, fd))
}

// IP header checksum calculation
fn calculate_ip_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    // sum each 2bytes
    for i in (0..header.len()).step_by(2) {
        let word = u16::from_be_bytes([header[i], header[i + 1]]);
        sum += word as u32;
    }

    // carry
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    } 

    // 1's complement
    !sum as u16
}

// TCP checksum calculation (pseudo header)
fn calculate_tcp_checksum(src_ip: u32, dst_ip: u32, tcp_segment: &[u8],) -> u16 {
    let mut sum: u32 = 0;

    // Pseudo header
    sum += src_ip >> 16;
    sum += src_ip & 0xFFFF;
    sum += dst_ip >> 16;
    sum += dst_ip & 0xFFFF;
    sum += 6;
    sum += tcp_segment.len() as u32;

    // Tcp segment
    for i in (0..tcp_segment.len()).step_by(2) {
        let word = if i + 1 < tcp_segment.len() {
            u16::from_be_bytes([tcp_segment[i], tcp_segment[i + 1]])
        } else {
            u16::from_be_bytes([tcp_segment[i], 0])
        };

        sum += word as u32;
    }

    // carry 
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // 1's complement
    !sum as u16
}

// make http 302 response packet
fn build_http_302_response(packet: &[u8], output: &mut [u8],) -> anyhow::Result<usize> {
    // 1. read metadata
    let meta = unsafe {
        &*(packet.as_ptr() as *const HttpPacketMetadata)
    };

    // tmp debug
    info!("Building 302 for {}:{} -> {}:{}", 
        Ipv4Addr::from(u32::from_be(meta.src_ip)),
        u16::from_be(meta.src_port),
        Ipv4Addr::from(u32::from_be(meta.dst_ip)),
        u16::from_be(meta.dst_port)
    );

    // 2. HTTP 302 str
    let http_body = format!(
        "HTTP/1.1 302 Found\r\n\
         Location: http://{}/\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\
         \r\n",
        SINKHOLE_IP
    );
    let http_data = http_body.as_bytes();

    // 3. calculate packet size
    let eth_size = mem::size_of::<EthHdr>();
    let ip_size = mem::size_of::<Ipv4Hdr>();
    let tcp_size = mem::size_of::<TcpHdr>();
    let total_size = eth_size + ip_size + tcp_size + http_data.len();

    if total_size > output.len() {
        anyhow::bail!("Buffer too small: need {}, have {}", total_size, output.len());
    }

    let mut offset = 0;

    // 4. write ethernet header
    let eth_hdr = unsafe { &mut *(output.as_mut_ptr().add(offset) as *mut EthHdr) };
    eth_hdr.dst_addr = meta.src_mac;    // origin src -> response dst
    eth_hdr.src_addr = meta.dst_mac;    // origin dst -> response src
    eth_hdr.ether_type = u16::to_be(0x0800); // IPV4
    offset += eth_size;

    // 5. write ip header
    let ip_hdr = unsafe { &mut *(output.as_mut_ptr().add(offset) as *mut Ipv4Hdr) };
    ip_hdr.vihl = (4 << 4) | 5; // version = 4, ihl = 5
    ip_hdr.tos = 0;
    ip_hdr.tot_len = u16::to_be_bytes((ip_size + tcp_size + http_data.len()) as u16);
    ip_hdr.id = u16::to_be_bytes(0x1234);
    ip_hdr.frags = u16::to_be_bytes(0x4000); // Don't fragment
    ip_hdr.ttl = 64;
    ip_hdr.proto = IpProto::Tcp;    // TCP
    ip_hdr.src_addr = meta.dst_ip.to_be_bytes();    // origin dst -> response src
    ip_hdr.dst_addr = meta.src_ip.to_be_bytes();    // origin src -> response dst
    ip_hdr.check = [0, 0];  // checksum placeholder

    // calculate IP checksum (after all fields set)
    let ip_header_bytes = unsafe {
        std::slice::from_raw_parts(ip_hdr as *const _ as *const u8, ip_size)
    };
    let ip_checksum = calculate_ip_checksum(ip_header_bytes);
    ip_hdr.check = ip_checksum.to_be_bytes();
    offset += ip_size;

    // 6. write tcp header
    let tcp_hdr = unsafe { &mut *(output.as_mut_ptr().add(offset) as *mut TcpHdr) };
    tcp_hdr.dest = meta.src_port.to_be_bytes(); // origin dst -> response src
    tcp_hdr.source = meta.dst_port.to_be_bytes();   // origin src -> response dst
    tcp_hdr.seq = u32::to_be_bytes(1);
    tcp_hdr.ack_seq = u32::to_be_bytes(meta.tcp_seq.wrapping_add(1));
    tcp_hdr.set_doff(5);   // data offset = 20 bytes (5*4)
    tcp_hdr.set_psh(1);   // PSH flag
    tcp_hdr.set_ack(1);   // ACK flag
    tcp_hdr.window = u16::to_be_bytes(65535);
    tcp_hdr.check = [0, 0];
    tcp_hdr.urg_ptr = u16::to_be_bytes(0);
    offset += tcp_size;

    // 7. copy http data
    output[offset..offset + http_data.len()].copy_from_slice(http_data);

    // 8. calculate TCP checksum (after HTTP data copied)
    let tcp_segment_start = eth_size + ip_size;
    let tcp_segment_len = tcp_size + http_data.len();
    let tcp_segment = &output[tcp_segment_start..tcp_segment_start + tcp_segment_len];

    let tcp_checksum = calculate_tcp_checksum(
        u32::from_be_bytes(meta.dst_ip.to_be_bytes()),  // src IP (response perspective)
        u32::from_be_bytes(meta.src_ip.to_be_bytes()),  // dst IP (response perspective)
        tcp_segment,
    );

    // update TCP checksum
    let tcp_hdr = unsafe {
        &mut *(output.as_mut_ptr().add(eth_size + ip_size) as *mut TcpHdr)
    };
    tcp_hdr.check = tcp_checksum.to_be_bytes();

    Ok(total_size)
}

// packet handler
async fn packet_handler(
    mut tx_queue: xsk_rs::TxQueue,
    mut rx_queue: xsk_rs::RxQueue,
    umem: xsk_rs::Umem,
    mut frame_descs: Vec<xsk_rs::FrameDesc>,
) {
    info!("Starting packet handler...");

    let mut response_buffer = vec![0u8; 2048];
    const BATCH_SIZE: usize = 64;

    loop {
        // RX용 frame descriptors 준비
        let mut rx_frames: Vec<_> = frame_descs.iter().take(BATCH_SIZE).cloned().collect();

        // receive from RX queue
        let frames_received = unsafe {
            rx_queue.poll_and_consume(&mut rx_frames, BATCH_SIZE as i32)
        }.unwrap_or(0);

        for frame_desc in rx_frames.iter().take(frames_received) {
            // 패킷 데이터 읽기
            let data = unsafe { umem.data(frame_desc) };
            let packet_data = data.contents();
            debug!("Received packet: {} bytes", packet_data.len());

            // HTTP 302 응답 생성
            match build_http_302_response(packet_data, &mut response_buffer) {
                Ok(response_size) => {
                    debug!("Built 302 response: {} bytes", response_size);

                    // TX용 frame descriptor 가져오기
                    if let Some(mut tx_desc) = frame_descs.pop() {
                        // UMEM에 응답 복사
                        unsafe {
                            umem.data_mut(&mut tx_desc)
                                .cursor()
                                .write_all(&response_buffer[..response_size])
                                .expect("Failed to write response to UMEM");
                        }

                        // TX queue로 전송
                        match unsafe { tx_queue.produce_and_wakeup(&[tx_desc]) } {
                            Ok(n) if n > 0 => {
                                debug!("Sent 302 response");
                            }
                            _ => {
                                warn!("Failed to send TX frame");
                                // 실패시 descriptor 다시 돌려놓기
                                frame_descs.push(tx_desc);
                            }
                        }
                    } else {
                        warn!("No available TX frame descriptors");
                    }
                }
                Err(e) => {
                    warn!("Failed to build 302 response: {}", e);
                }
            }
        }

        if frames_received > 0 {
            debug!("Processed {} frames", frames_received);
        }

        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/xdptest"
    )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    let iface = &opt.iface;
    let tx_iface = &opt.tx_iface;

    let mut blocklist: HashMap<_, u32, u32> = HashMap::try_from(ebpf.map_mut("BLOCKLIST").unwrap())?;
    let block_addr: u32 = Ipv4Addr::new(192,168,0,40).into();
    blocklist.insert(block_addr, 0, 0)?;

    // AF_XDP socket create (TX용은 tx_iface 사용)
    let (tx_queue, rx_queue, umem, descriptors, socket_fd) = create_af_xdp_socket(tx_iface)?;

    // register XSKS_MAP socket FD
    let mut xsks_map: XskMap<_> = ebpf
        .map_mut("XSKS_MAP")
        .ok_or_else(|| anyhow::anyhow!("XSKS_MAP not found"))?
        .try_into()?;
    xsks_map.set(0, socket_fd, 0)?;

    info!("AF_XDP socket created and registerd");

    // XDP attach
    let program: &mut Xdp = ebpf.program_mut("xdptest").unwrap().try_into()?;
    program.load()?;
    program.attach(&iface, XdpFlags::default())
        .context("failed to attach the XDP program")?;

    // packet process tasck spawn
    tokio::spawn(async move {
        packet_handler(tx_queue, rx_queue, umem, descriptors).await;
    });

    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");
    ctrl_c.await?;
    println!("Exiting...");

    Ok(())
}
