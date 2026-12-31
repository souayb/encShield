//! The site name in QUIC (HTTP/3) connections.
//!
//! A QUIC client's first packets (Initial) carry the TLS ClientHello, and with it the server
//! name, just like HTTPS over TCP. They are encrypted, but with keys derived from the
//! connection ID in the packet itself (RFC 9001 §5.2), so anyone on the path can read them,
//! which is exactly what this answers ("what can my ISP see?"). Browsers use QUIC for many
//! sites, so without this the names of those visits were missing.
//!
//! Chrome splits its ClientHello across several CRYPTO frames in shuffled order, and across
//! two packets when it carries post-quantum key shares, so frames are reassembled by offset
//! per connection before the hello is parsed.

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes128Gcm;
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::BTreeMap;

use super::protocols::{parse_client_hello, ClientHello};

const V1: u32 = 0x0000_0001;
const V2: u32 = 0x6b33_43cf;
const V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Keys protecting the client's Initial packets.
#[derive(Debug, PartialEq, Eq)]
pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

fn expand_label(secret: &[u8], label: &str, out: &mut [u8]) {
    // HKDF-Expand-Label (RFC 8446 §7.1) with an empty context.
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    Hkdf::<Sha256>::from_prk(secret)
        .expect("32-byte PRK")
        .expand(&info, out)
        .expect("valid length");
}

/// Derives the client Initial keys for a destination connection ID.
pub fn client_initial_keys(version: u32, dcid: &[u8]) -> Option<InitialKeys> {
    let (salt, prefix) = match version {
        V1 => (&V1_SALT, "quic"),
        V2 => (&V2_SALT, "quicv2"),
        _ => return None,
    };
    let (initial, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let mut client = [0u8; 32];
    expand_label(&initial, "client in", &mut client);
    let mut keys = InitialKeys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    expand_label(&client, &format!("{prefix} key"), &mut keys.key);
    expand_label(&client, &format!("{prefix} iv"), &mut keys.iv);
    expand_label(&client, &format!("{prefix} hp"), &mut keys.hp);
    Some(keys)
}

/// The 5-byte header-protection mask for a 16-byte sample.
pub fn hp_mask(hp: &[u8; 16], sample: &[u8]) -> [u8; 5] {
    let cipher = Aes128::new(GenericArray::from_slice(hp));
    let mut block = GenericArray::clone_from_slice(&sample[..16]);
    cipher.encrypt_block(&mut block);
    [block[0], block[1], block[2], block[3], block[4]]
}

fn varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *data.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = data.get(*pos..*pos + len)?;
    let mut v = u64::from(first & 0x3f);
    for b in &bytes[1..] {
        v = (v << 8) | u64::from(*b);
    }
    *pos += len;
    Some(v)
}

/// A decrypted client Initial packet: its destination connection ID and CRYPTO frames.
pub struct Initial {
    #[allow(dead_code)] // read by the tests; kept for debugging captures
    pub dcid: Vec<u8>,
    pub crypto: Vec<(u64, Vec<u8>)>,
}

/// Decrypts the client Initial packet at the start of a UDP payload. `None` for anything else
/// (short-header packets, server packets, other versions, or a payload that doesn't authenticate).
pub fn decrypt_client_initial(datagram: &[u8]) -> Option<Initial> {
    let first = *datagram.first()?;
    if first & 0xc0 != 0xc0 {
        return None; // not a long header with the fixed bit
    }
    let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
    let initial_type = match version {
        V1 => 0b00,
        V2 => 0b01,
        _ => return None,
    };
    if (first >> 4) & 0b11 != initial_type {
        return None;
    }
    let mut pos = 5;
    let dcid_len = usize::from(*datagram.get(pos)?);
    let dcid = datagram.get(pos + 1..pos + 1 + dcid_len)?.to_vec();
    pos += 1 + dcid_len;
    let scid_len = usize::from(*datagram.get(pos)?);
    pos += 1 + scid_len;
    let token_len = varint(datagram, &mut pos)? as usize;
    pos += token_len;
    let length = varint(datagram, &mut pos)? as usize;
    let pn_offset = pos;
    let end = pn_offset.checked_add(length)?;
    if end > datagram.len() || length < 20 {
        return None;
    }

    let keys = client_initial_keys(version, &dcid)?;
    let mask = hp_mask(&keys.hp, datagram.get(pn_offset + 4..pn_offset + 20)?);
    let mut header = datagram[..pn_offset].to_vec();
    header[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(header[0] & 0x03) + 1;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = datagram[pn_offset + i] ^ mask[1 + i];
        header.push(b);
        pn = (pn << 8) | u64::from(b);
    }
    let mut nonce = keys.iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let cipher = Aes128Gcm::new(GenericArray::from_slice(&keys.key));
    let plain = cipher
        .decrypt(
            GenericArray::from_slice(&nonce),
            Payload {
                msg: &datagram[pn_offset + pn_len..end],
                aad: &header,
            },
        )
        .ok()?;
    Some(Initial {
        dcid,
        crypto: crypto_frames(&plain),
    })
}

/// CRYPTO frames in a decrypted Initial payload. Stops at the first frame it doesn't know,
/// since a client Initial only carries PADDING, PING, ACK and CRYPTO.
fn crypto_frames(plain: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < plain.len() {
        let Some(kind) = varint(plain, &mut pos) else {
            break;
        };
        match kind {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                // ACK: largest, delay, range count, first range, then (gap, length) pairs [+ ECN counts].
                let mut fields = || varint(plain, &mut pos);
                let (Some(_), Some(_), Some(ranges), Some(_)) =
                    (fields(), fields(), fields(), fields())
                else {
                    break;
                };
                let extra = ranges * 2 + if kind == 0x03 { 3 } else { 0 };
                if (0..extra).any(|_| varint(plain, &mut pos).is_none()) {
                    break;
                }
            }
            0x06 => {
                let (Some(offset), Some(len)) = (varint(plain, &mut pos), varint(plain, &mut pos))
                else {
                    break;
                };
                let Some(data) = plain.get(pos..pos + len as usize) else {
                    break;
                };
                out.push((offset, data.to_vec()));
                pos += len as usize;
            }
            _ => break,
        }
    }
    out
}

/// Collects one connection's CRYPTO data until the ClientHello can be read.
#[derive(Default)]
pub struct HelloAssembler {
    pieces: BTreeMap<u64, Vec<u8>>,
    pub done: bool,
}

impl HelloAssembler {
    /// Adds frames; returns the hello once its server name (or the whole extension block) is in.
    pub fn add(&mut self, frames: Vec<(u64, Vec<u8>)>) -> Option<ClientHello> {
        if self.done {
            return None;
        }
        for (offset, data) in frames {
            self.pieces.entry(offset).or_insert(data);
        }
        // Contiguous bytes from offset 0.
        let mut stream: Vec<u8> = Vec::new();
        for (offset, data) in &self.pieces {
            let offset = *offset as usize;
            if offset > stream.len() {
                break;
            }
            if offset + data.len() > stream.len() {
                stream.extend_from_slice(&data[stream.len() - offset..]);
            }
        }
        if stream.len() < 4 || stream[0] != 0x01 {
            return None;
        }
        // CRYPTO carries bare handshake messages; give the parser the TLS record header it expects.
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(stream.len().min(0xffff) as u16).to_be_bytes());
        record.extend_from_slice(&stream);
        let hello = parse_client_hello(&record)?;
        if hello.sni.is_some() || hello.complete {
            self.done = true;
            return Some(hello);
        }
        None
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 9001 Appendix A.1 and A.2.
    #[test]
    fn derives_the_rfc_9001_client_keys_and_mask() {
        let keys = client_initial_keys(V1, &hex("8394c8f03e515708")).unwrap();
        assert_eq!(keys.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(keys.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(keys.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        assert_eq!(
            hp_mask(&keys.hp, &hex("d1b1c98dd7689fb8ec11d242b123dc9b")).to_vec(),
            hex("437b9aec36")
        );
    }

    /// Builds a protected client Initial the way a browser does, for the round-trip tests.
    pub(crate) fn protect(version: u32, dcid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
        let keys = client_initial_keys(version, dcid).unwrap();
        let type_bits = if version == V2 { 0b01 } else { 0b00 };
        let mut payload = frames.to_vec();
        payload.resize(payload.len().max(1162), 0); // PADDING, as clients pad Initials to 1200 bytes
        let length = 4 + payload.len() + 16;
        let mut header = vec![0xc0 | (type_bits << 4) | 0x03];
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // no source connection ID
        header.push(0); // no token
        header.extend_from_slice(&(0x4000 | length as u16).to_be_bytes());
        let pn_offset = header.len();
        header.extend_from_slice(&pn.to_be_bytes());
        let mut nonce = keys.iv;
        for (i, b) in u64::from(pn).to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let cipher = Aes128Gcm::new(GenericArray::from_slice(&keys.key));
        let sealed = cipher
            .encrypt(
                GenericArray::from_slice(&nonce),
                Payload {
                    msg: &payload,
                    aad: &header,
                },
            )
            .unwrap();
        let mut packet = header;
        packet.extend_from_slice(&sealed);
        let mask = hp_mask(&keys.hp, &packet[pn_offset + 4..pn_offset + 20]);
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    pub(crate) fn crypto(offset: u64, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0x06];
        f.extend_from_slice(&(0x4000 | offset as u16).to_be_bytes());
        f.extend_from_slice(&(0x4000 | data.len() as u16).to_be_bytes());
        f.extend_from_slice(data);
        f
    }

    /// A ClientHello handshake message (no record header) for `host`, padded by a big key share.
    pub(crate) fn client_hello(host: &str, key_share: usize) -> Vec<u8> {
        let mut ext = Vec::new();
        let name = host.as_bytes();
        ext.extend_from_slice(&[0x00, 0x33]); // key_share first, so the name lands in the second packet
        ext.extend_from_slice(&(key_share as u16).to_be_bytes());
        ext.extend(std::iter::repeat_n(0xab, key_share));
        ext.extend_from_slice(&[0x00, 0x00]);
        ext.extend_from_slice(&((name.len() + 5) as u16).to_be_bytes());
        ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);
        let mut body = vec![0x03, 0x03];
        body.extend([7u8; 32]); // random
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one suite
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut msg = vec![0x01];
        msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn reads_the_name_from_a_hello_split_and_shuffled_across_two_packets() {
        let dcid = hex("0011223344556677");
        let hello = client_hello("www.pornhub.com", 1300);
        let (a, b) = hello.split_at(700);
        let (a1, a2) = a.split_at(300);
        // Packet 1: second chunk before the first, with a PING between (Chrome's "chaos protection").
        let mut p1 = crypto(300, a2);
        p1.push(0x01);
        p1.extend(crypto(0, a1));
        let p2 = crypto(700, b);

        let mut asm = HelloAssembler::default();
        let first = decrypt_client_initial(&protect(V1, &dcid, 0, &p1)).unwrap();
        assert_eq!(first.dcid, dcid);
        assert!(
            asm.add(first.crypto).is_none(),
            "name is in the second packet"
        );
        let second = decrypt_client_initial(&protect(V1, &dcid, 1, &p2)).unwrap();
        assert_eq!(
            asm.add(second.crypto).unwrap().sni.as_deref(),
            Some("www.pornhub.com")
        );
        assert!(asm.done);
    }

    #[test]
    fn decodes_quic_version_2() {
        let dcid = hex("a1a2a3a4a5a6a7a8");
        let packet = protect(V2, &dcid, 0, &crypto(0, &client_hello("example.org", 32)));
        let initial = decrypt_client_initial(&packet).unwrap();
        assert_eq!(
            HelloAssembler::default()
                .add(initial.crypto)
                .unwrap()
                .sni
                .as_deref(),
            Some("example.org")
        );
    }

    #[test]
    fn ignores_tampered_and_non_initial_packets() {
        let dcid = hex("0102030405060708");
        let mut packet = protect(V1, &dcid, 0, &crypto(0, &client_hello("example.org", 32)));
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert!(decrypt_client_initial(&packet).is_none());
        assert!(decrypt_client_initial(&[0x40, 1, 2, 3, 4, 5, 6, 7, 8]).is_none()); // short header
        assert!(decrypt_client_initial(&[0xc0, 0, 0, 0, 2, 0]).is_none()); // unknown version
    }
}
