//! Reader for classic pcap and pcapng files, plus just enough link/IP/TCP/UDP
//! decoding to hand the analyser the pieces an ISP could read.
//!
//! Both capture tools write one of these: `tcpdump -w` (macOS) produces pcap and
//! `pktmon etl2pcap` (Windows) produces pcapng. Everything here is pure and works
//! on a byte slice so it can be unit-tested without capturing anything.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One captured frame. `orig_len` is the length on the wire; `data` may be
/// shorter because capture tools truncate packets (snaplen).
pub struct Frame<'a> {
    pub link_type: u32,
    pub orig_len: u32,
    pub data: &'a [u8],
}

const LINK_NULL: u32 = 0;
const LINK_ETHERNET: u32 = 1;
const LINK_RAW_12: u32 = 12;
const LINK_RAW: u32 = 101;
const LINK_LOOP: u32 = 108;
const LINK_LINUX_SLL: u32 = 113;
const LINK_LINUX_SLL2: u32 = 276;

#[derive(Clone, Copy)]
struct Endian(bool); // true = little endian

impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        if self.0 {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.0 {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }
}

/// Calls `visit` for every frame in the file. Returns an error only when the
/// file isn't a recognizable capture; a file that's cut off mid-record yields
/// the frames before the cut (a capture stopped abruptly is normal).
pub fn for_each_frame<'a>(bytes: &'a [u8], mut visit: impl FnMut(Frame<'a>)) -> Result<(), String> {
    if bytes.len() < 4 {
        return Err("The capture file is empty".into());
    }
    match u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) {
        0xa1b2_c3d4 | 0xa1b2_3c4d => read_pcap(bytes, Endian(true), &mut visit),
        0xd4c3_b2a1 | 0x4d3c_b2a1 => read_pcap(bytes, Endian(false), &mut visit),
        0x0a0d_0d0a => read_pcapng(bytes, &mut visit),
        _ => Err("The capture file isn't in pcap or pcapng format".into()),
    }
}

fn read_pcap<'a>(
    bytes: &'a [u8],
    endian: Endian,
    visit: &mut impl FnMut(Frame<'a>),
) -> Result<(), String> {
    if bytes.len() < 24 {
        return Err("The capture file header is truncated".into());
    }
    let link_type = endian.u32(&bytes[20..24]);
    let mut pos = 24;
    while pos + 16 <= bytes.len() {
        let incl = endian.u32(&bytes[pos + 8..pos + 12]) as usize;
        let orig = endian.u32(&bytes[pos + 12..pos + 16]);
        pos += 16;
        if pos + incl > bytes.len() {
            break;
        }
        visit(Frame {
            link_type,
            orig_len: orig,
            data: &bytes[pos..pos + incl],
        });
        pos += incl;
    }
    Ok(())
}

/// Reads a classic pcap file that is still being written (`tcpdump -U -w`): feed it the bytes
/// appended since the last call and it visits each complete record, keeping a partial one for
/// the next call.
#[derive(Default)]
pub struct PcapStream {
    buf: Vec<u8>,
    header: Option<(Endian, u32)>,
}

impl PcapStream {
    pub fn feed(&mut self, bytes: &[u8], mut visit: impl FnMut(Frame<'_>)) -> Result<(), String> {
        self.buf.extend_from_slice(bytes);
        if self.header.is_none() {
            if self.buf.len() < 24 {
                return Ok(());
            }
            let endian =
                match u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) {
                    0xa1b2_c3d4 | 0xa1b2_3c4d => Endian(true),
                    0xd4c3_b2a1 | 0x4d3c_b2a1 => Endian(false),
                    _ => return Err("The live capture isn't in pcap format".into()),
                };
            self.header = Some((endian, endian.u32(&self.buf[20..24])));
            self.buf.drain(..24);
        }
        let (endian, link_type) = self.header.expect("set above");
        let mut pos = 0;
        while pos + 16 <= self.buf.len() {
            let incl = endian.u32(&self.buf[pos + 8..pos + 12]) as usize;
            let orig = endian.u32(&self.buf[pos + 12..pos + 16]);
            if incl > 262_144 {
                return Err("The live capture is corrupt".into());
            }
            if pos + 16 + incl > self.buf.len() {
                break;
            }
            visit(Frame {
                link_type,
                orig_len: orig,
                data: &self.buf[pos + 16..pos + 16 + incl],
            });
            pos += 16 + incl;
        }
        self.buf.drain(..pos);
        Ok(())
    }
}

fn read_pcapng<'a>(bytes: &'a [u8], visit: &mut impl FnMut(Frame<'a>)) -> Result<(), String> {
    let mut pos = 0;
    let mut endian = Endian(true);
    let mut interfaces: Vec<u32> = Vec::new();
    while pos + 12 <= bytes.len() {
        // The section header's byte-order magic decides how everything after it reads.
        if bytes[pos..pos + 4] == [0x0a, 0x0d, 0x0d, 0x0a] {
            if pos + 12 > bytes.len() {
                break;
            }
            let magic = &bytes[pos + 8..pos + 12];
            endian = match magic {
                [0x4d, 0x3c, 0x2b, 0x1a] => Endian(true),
                [0x1a, 0x2b, 0x3c, 0x4d] => Endian(false),
                _ => return Err("The pcapng file has an unknown byte order".into()),
            };
            interfaces.clear();
        }
        let block_type = endian.u32(&bytes[pos..pos + 4]);
        let total = endian.u32(&bytes[pos + 4..pos + 8]) as usize;
        if total < 12 || pos + total > bytes.len() {
            break;
        }
        let body = &bytes[pos + 8..pos + total - 4];
        match block_type {
            // Interface description
            1 if body.len() >= 4 => interfaces.push(u32::from(endian.u16(&body[0..2]))),
            // Enhanced packet
            6 if body.len() >= 20 => {
                let iface = endian.u32(&body[0..4]) as usize;
                let caplen = endian.u32(&body[12..16]) as usize;
                let orig = endian.u32(&body[16..20]);
                if 20 + caplen <= body.len() {
                    let link_type = interfaces.get(iface).copied().unwrap_or(LINK_ETHERNET);
                    visit(Frame {
                        link_type,
                        orig_len: orig,
                        data: &body[20..20 + caplen],
                    });
                }
            }
            // Simple packet (always interface 0)
            3 if body.len() >= 4 => {
                let orig = endian.u32(&body[0..4]);
                let data = &body[4..];
                let data = &data[..data.len().min(orig as usize)];
                visit(Frame {
                    link_type: interfaces.first().copied().unwrap_or(LINK_ETHERNET),
                    orig_len: orig,
                    data,
                });
            }
            _ => {}
        }
        pos += total;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
    Other,
}

pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub transport: Transport,
    pub src_port: u16,
    pub dst_port: u16,
    /// TCP sequence number of the first payload byte.
    pub tcp_seq: u32,
    /// Transport payload as far as it was captured.
    pub payload: &'a [u8],
}

/// Decodes a frame down to its transport payload. `None` for anything that
/// isn't IPv4/IPv6 (ARP, LLDP, …) or is too short to read.
pub fn decode<'a>(frame: &Frame<'a>) -> Option<Packet<'a>> {
    let ip = ip_payload(frame.link_type, frame.data)?;
    match ip.first()? >> 4 {
        4 => decode_v4(ip),
        6 => decode_v6(ip),
        _ => None,
    }
}

fn ip_payload(link_type: u32, data: &[u8]) -> Option<&[u8]> {
    match link_type {
        LINK_ETHERNET => {
            let mut ethertype = u16::from_be_bytes([*data.get(12)?, *data.get(13)?]);
            let mut offset = 14;
            // 802.1Q / QinQ VLAN tags
            while ethertype == 0x8100 || ethertype == 0x88a8 {
                ethertype = u16::from_be_bytes([*data.get(offset + 2)?, *data.get(offset + 3)?]);
                offset += 4;
            }
            matches!(ethertype, 0x0800 | 0x86dd)
                .then(|| data.get(offset..))
                .flatten()
        }
        // BSD loopback / utun: a 4-byte address family precedes the IP header.
        LINK_NULL | LINK_LOOP => data.get(4..),
        LINK_RAW | LINK_RAW_12 => Some(data),
        LINK_LINUX_SLL => data.get(16..),
        LINK_LINUX_SLL2 => data.get(20..),
        _ => None,
    }
}

fn decode_v4(ip: &[u8]) -> Option<Packet<'_>> {
    if ip.len() < 20 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    let fragment_offset = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
    let src = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
    let end = if total >= ihl {
        total.min(ip.len())
    } else {
        ip.len()
    };
    let body = ip.get(ihl..end)?;
    if fragment_offset != 0 {
        return Some(other(src, dst));
    }
    transport(src, dst, ip[9], body)
}

fn decode_v6(ip: &[u8]) -> Option<Packet<'_>> {
    if ip.len() < 40 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&ip[8..24]);
    let src = IpAddr::V6(Ipv6Addr::from(octets));
    octets.copy_from_slice(&ip[24..40]);
    let dst = IpAddr::V6(Ipv6Addr::from(octets));
    let mut next = ip[6];
    let mut offset = 40;
    // Walk past extension headers to the transport header.
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let len = (usize::from(*ip.get(offset + 1)?) + 1) * 8;
                next = *ip.get(offset)?;
                offset += len;
            }
            44 => {
                next = *ip.get(offset)?;
                offset += 8;
            }
            _ => break,
        }
    }
    transport(src, dst, next, ip.get(offset..)?)
}

fn other<'a>(src: IpAddr, dst: IpAddr) -> Packet<'a> {
    Packet {
        src,
        dst,
        transport: Transport::Other,
        src_port: 0,
        dst_port: 0,
        tcp_seq: 0,
        payload: &[],
    }
}

fn transport<'a>(src: IpAddr, dst: IpAddr, proto: u8, body: &'a [u8]) -> Option<Packet<'a>> {
    match proto {
        6 => {
            if body.len() < 20 {
                return None;
            }
            let header = usize::from(body[12] >> 4) * 4;
            Some(Packet {
                src,
                dst,
                transport: Transport::Tcp,
                src_port: u16::from_be_bytes([body[0], body[1]]),
                dst_port: u16::from_be_bytes([body[2], body[3]]),
                tcp_seq: u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                payload: body.get(header..).unwrap_or(&[]),
            })
        }
        17 => {
            if body.len() < 8 {
                return None;
            }
            Some(Packet {
                src,
                dst,
                transport: Transport::Udp,
                src_port: u16::from_be_bytes([body[0], body[1]]),
                dst_port: u16::from_be_bytes([body[2], body[3]]),
                tcp_seq: 0,

                payload: &body[8..],
            })
        }
        _ => Some(other(src, dst)),
    }
}
