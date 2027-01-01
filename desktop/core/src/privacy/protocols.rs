//! Parsers for the two things an ISP can read in "encrypted" traffic: DNS
//! messages (plaintext on port 53) and the TLS ClientHello (carries the server
//! name in the clear unless Encrypted Client Hello is used).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, PartialEq, Eq)]
pub struct DnsMessage {
    pub is_response: bool,
    /// Name from the first question, lower-cased, without the trailing dot.
    pub name: String,
    pub qtype: u16,
    /// Addresses from A/AAAA answers (responses only).
    pub addresses: Vec<IpAddr>,
}

pub fn parse_dns(data: &[u8]) -> Option<DnsMessage> {
    if data.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let questions = u16::from_be_bytes([data[4], data[5]]);
    let answers = u16::from_be_bytes([data[6], data[7]]);
    if questions != 1 {
        return None;
    }
    let (name, mut pos) = read_name(data, 12)?;
    let qtype = u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]);
    pos += 4;

    let is_response = flags & 0x8000 != 0;
    let mut addresses = Vec::new();
    if is_response {
        for _ in 0..answers {
            let Some((_, after)) = read_name(data, pos) else {
                break;
            };
            let Some(header) = data.get(after..after + 10) else {
                break;
            };
            let rtype = u16::from_be_bytes([header[0], header[1]]);
            let rdlen = usize::from(u16::from_be_bytes([header[8], header[9]]));
            let Some(rdata) = data.get(after + 10..after + 10 + rdlen) else {
                break;
            };
            match (rtype, rdlen) {
                (1, 4) => addresses.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                ))),
                (28, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
            pos = after + 10 + rdlen;
        }
    }
    Some(DnsMessage {
        is_response,
        name,
        qtype,
        addresses,
    })
}

/// Reads a (possibly compressed) domain name; returns it and the offset just
/// past it in the original position (compression pointers don't advance it).
fn read_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut resume: Option<usize> = None;
    for _ in 0..64 {
        let len = *data.get(pos)?;
        if len == 0 {
            let end = resume.unwrap_or(pos + 1);
            return Some((labels.join(".").to_ascii_lowercase(), end));
        }
        if len & 0xc0 == 0xc0 {
            let target = (usize::from(len & 0x3f) << 8) | usize::from(*data.get(pos + 1)?);
            resume.get_or_insert(pos + 2);
            pos = target;
            continue;
        }
        let label = data.get(pos + 1..pos + 1 + usize::from(len))?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += 1 + usize::from(len);
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub sni: Option<String>,
    /// The hello carries an Encrypted Client Hello extension, so `sni` (if any)
    /// is only the provider's generic outer name.
    pub ech: bool,
    /// The whole extension block was available, so a missing `sni` is final.
    pub complete: bool,
}

/// Parses a TLS record holding a ClientHello. `None` if `data` isn't one.
/// Tolerates a truncated tail so a hello that spans packets can still yield
/// its SNI once enough bytes have arrived.
pub fn parse_client_hello(data: &[u8]) -> Option<ClientHello> {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01 {
        return None;
    }
    let mut r = Reader { data, pos: 9 };
    r.skip(2 + 32)?; // client version + random
    let session = usize::from(r.u8()?);
    r.skip(session)?;
    let suites = usize::from(r.u16()?);
    r.skip(suites)?;
    let compression = usize::from(r.u8()?);
    r.skip(compression)?;
    let ext_len = usize::from(r.u16().unwrap_or(0));
    let ext_end = r.pos + ext_len;
    let complete = ext_end <= data.len();

    let mut hello = ClientHello {
        sni: None,
        ech: false,
        complete,
    };
    while r.pos + 4 <= data.len().min(ext_end) {
        let kind = r.u16()?;
        let len = usize::from(r.u16()?);
        let body_start = r.pos;
        match kind {
            0x0000 if hello.sni.is_none() => {
                // server_name_list: u16 list length, then (u8 type, u16 len, name)
                if let Some(list) = data.get(body_start..(body_start + len).min(data.len())) {
                    if list.len() >= 5 && list[2] == 0 {
                        let name_len = usize::from(u16::from_be_bytes([list[3], list[4]]));
                        if let Some(name) = list.get(5..5 + name_len) {
                            hello.sni = Some(String::from_utf8_lossy(name).to_ascii_lowercase());
                        }
                    }
                }
            }
            0xfe0d => hello.ech = true,
            _ => {}
        }
        r.pos = body_start + len;
    }
    Some(hello)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn skip(&mut self, n: usize) -> Option<()> {
        if self.pos + n > self.data.len() {
            return None;
        }
        self.pos += n;
        Some(())
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let v = u16::from_be_bytes([*self.data.get(self.pos)?, *self.data.get(self.pos + 1)?]);
        self.pos += 2;
        Some(v)
    }
}

/// True when `data` begins a TLS handshake record, so a TCP flow should be
/// watched for a (possibly multi-segment) ClientHello.
pub fn looks_like_tls_handshake(data: &[u8]) -> bool {
    data.len() >= 6 && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01
}
