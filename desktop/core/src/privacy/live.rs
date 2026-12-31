//! Site names for the live Network page, learned from a capture that keeps running (the macOS
//! site-name watcher, `macos::site_watch`). It records only DNS answers and the first packet of
//! each HTTPS/QUIC handshake, and this turns them into "this address is that site", which is
//! what Windows gets from its DNS cache. Pure, so it's tested with synthetic packets.

use std::collections::HashMap;
use std::net::IpAddr;

use super::capture_file::{decode, PcapStream, Transport};
use super::protocols::{parse_client_hello, parse_dns};
use super::quic::{decrypt_client_initial, HelloAssembler};

type FlowKey = (IpAddr, u16, IpAddr, u16);

/// The tcpdump filter for the watcher: DNS answers, TLS handshake records to port 443, and QUIC
/// long-header packets to port 443. Nothing that carries page content.
pub const WATCH_FILTER: &str =
    "udp src port 53 or (tcp dst port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16) or (udp dst port 443 and (udp[8] & 0xc0) = 0xc0)";

#[derive(Default)]
pub struct NameLearner {
    stream: PcapStream,
    quic: HashMap<FlowKey, HelloAssembler>,
}

impl NameLearner {
    /// Feeds bytes appended to the capture file; returns (address, name) pairs found in them.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<(String, IpAddr)>, String> {
        let mut out = Vec::new();
        let quic = &mut self.quic;
        self.stream.feed(bytes, |frame| {
            let Some(pkt) = decode(&frame) else { return };
            match (pkt.transport, pkt.src_port, pkt.dst_port) {
                (Transport::Udp, 53, _) => {
                    if let Some(msg) = parse_dns(pkt.payload).filter(|m| m.is_response) {
                        out.extend(msg.addresses.into_iter().map(|ip| (msg.name.clone(), ip)));
                    }
                }
                (Transport::Tcp, _, 443) => {
                    if let Some(name) = parse_client_hello(pkt.payload).and_then(|h| h.sni) {
                        out.push((name, pkt.dst));
                    }
                }
                (Transport::Udp, _, 443) => {
                    if let Some(initial) = decrypt_client_initial(pkt.payload) {
                        if quic.len() > 5_000 {
                            quic.retain(|_, a| !a.done);
                        }
                        if quic.len() > 5_000 {
                            quic.clear();
                        }
                        let assembler = quic
                            .entry((pkt.src, pkt.src_port, pkt.dst, pkt.dst_port))
                            .or_default();
                        if let Some(name) = assembler.add(initial.crypto).and_then(|h| h.sni) {
                            out.push((name, pkt.dst));
                        }
                    }
                }
                _ => {}
            }
        })?;
        Ok(out)
    }
}
