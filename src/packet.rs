use std::net::Ipv4Addr;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

pub const ARP_HTYPE_ETHERNET: u16 = 0x0001;
pub const ARP_PTYPE_IPV4: u16 = 0x0800;
pub const ARP_HLEN_ETHERNET: u8 = 6;
pub const ARP_PLEN_IPV4: u8 = 4;
pub const ARP_OP_REQUEST: u16 = 1;
pub const ARP_OP_REPLY: u16 = 2;

const ETHERNET_HEADER_LEN: usize = 14;
const MIN_IPV4_HEADER_LEN: usize = 20;
const MIN_TCP_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const ARP_IPV4_ETH_LEN: usize = 28;

const DNS_HEADER_LEN: usize = 12;
const MAX_DNS_QUESTIONS: usize = 16;
const MAX_DNS_QDCOUNT: usize = 64;
const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_NAME_LEN: usize = 255;
const MAX_DNS_POINTER_JUMPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetHeader {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub ethertype: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: u8,
    pub header_length: usize,
    pub total_length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub data_offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpPacket {
    pub opcode: u16, // 1 = Request, 2 = Reply
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportHeader {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    Other(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketView {
    Ipv4 {
        eth: EthernetHeader,
        ip: Ipv4Header,
        transport: TransportHeader,
        payload: Vec<u8>,
    },
    Arp {
        eth: EthernetHeader,
        arp: ArpPacket,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
}

impl DnsQuestion {
    /// Joins all labels with `.` into a dotted domain byte vector.
    pub fn qname_bytes(&self) -> Vec<u8> {
        let total_len: usize = self
            .labels
            .iter()
            .map(|label| label.len())
            .sum::<usize>()
            .saturating_add(self.labels.len().saturating_sub(1));
        let mut out = Vec::with_capacity(total_len);
        for (idx, label) in self.labels.iter().enumerate() {
            if idx > 0 {
                out.push(b'.');
            }
            out.extend_from_slice(label);
        }
        out
    }

    /// Returns the concatenated subdomain labels (excluding the rightmost 2 labels)
    /// when at least 3 labels exist, preventing parent-domain entropy dilution.
    pub fn subdomain_bytes(&self) -> Option<Vec<u8>> {
        if self.labels.len() <= 2 {
            return None;
        }
        let sub = &self.labels[..self.labels.len() - 2];
        let total_len: usize = sub
            .iter()
            .map(|label| label.len())
            .sum::<usize>()
            .saturating_add(sub.len().saturating_sub(1));
        let mut out = Vec::with_capacity(total_len);
        for (idx, label) in sub.iter().enumerate() {
            if idx > 0 {
                out.push(b'.');
            }
            out.extend_from_slice(label);
        }
        Some(out)
    }
}

fn parse_dns_name(payload: &[u8], start_offset: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut pos = start_offset;
    let mut next_offset_after_name: Option<usize> = None;
    let mut jumps: usize = 0;
    let mut visited_pointers: [usize; MAX_DNS_POINTER_JUMPS] = [0; MAX_DNS_POINTER_JUMPS];
    let mut total_wire_len: usize = 0;

    loop {
        let &len_byte = payload.get(pos)?;
        if len_byte == 0 {
            let end = match next_offset_after_name {
                Some(after_ptr) => after_ptr,
                None => pos.checked_add(1)?,
            };
            return Some((labels, end));
        }

        match len_byte & 0xC0 {
            0xC0 => {
                let &low_byte = payload.get(pos.checked_add(1)?)?;
                let ptr = (((len_byte & 0x3F) as usize) << 8) | (low_byte as usize);
                if ptr < DNS_HEADER_LEN || ptr >= payload.len() {
                    return None;
                }
                if jumps >= MAX_DNS_POINTER_JUMPS {
                    return None;
                }
                if visited_pointers[..jumps].contains(&ptr) {
                    return None;
                }
                visited_pointers[jumps] = ptr;
                jumps += 1;

                if next_offset_after_name.is_none() {
                    next_offset_after_name = Some(pos.checked_add(2)?);
                }
                pos = ptr;
            }
            0x00 => {
                let label_len = len_byte as usize;
                if label_len > MAX_DNS_LABEL_LEN {
                    return None;
                }
                total_wire_len = total_wire_len.checked_add(1)?.checked_add(label_len)?;
                if total_wire_len >= MAX_DNS_NAME_LEN {
                    return None;
                }
                let start = pos.checked_add(1)?;
                let end = start.checked_add(label_len)?;
                let label = payload.get(start..end)?;
                labels.push(label.to_vec());
                pos = end;
            }
            _ => return None,
        }
    }
}

/// Safely parses RFC 1035 DNS question entries from a UDP/53 DNS payload.
/// Guards against compression pointer cycles, out-of-bounds offsets, and unbounded counts.
pub fn parse_dns_questions(payload: &[u8]) -> Option<Vec<DnsQuestion>> {
    if payload.len() < DNS_HEADER_LEN {
        return None;
    }

    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    if qdcount == 0 || qdcount > MAX_DNS_QDCOUNT {
        return None;
    }

    let to_parse = qdcount.min(MAX_DNS_QUESTIONS);
    let mut questions = Vec::with_capacity(to_parse);
    let mut offset = DNS_HEADER_LEN;

    for _ in 0..to_parse {
        let (labels, next_offset) = parse_dns_name(payload, offset)?;
        let qtype_hi = *payload.get(next_offset)?;
        let qtype_lo = *payload.get(next_offset.checked_add(1)?)?;
        let qclass_hi = *payload.get(next_offset.checked_add(2)?)?;
        let qclass_lo = *payload.get(next_offset.checked_add(3)?)?;
        let qtype = u16::from_be_bytes([qtype_hi, qtype_lo]);
        let qclass = u16::from_be_bytes([qclass_hi, qclass_lo]);
        offset = next_offset.checked_add(4)?;
        questions.push(DnsQuestion {
            labels,
            qtype,
            qclass,
        });
    }

    Some(questions)
}

pub struct PacketParser;

impl PacketParser {
    pub fn parse(raw: &[u8]) -> Option<PacketView> {
        if raw.len() < ETHERNET_HEADER_LEN {
            return None;
        }

        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&raw[0..6]);
        src_mac.copy_from_slice(&raw[6..12]);
        let ethertype = u16::from_be_bytes([raw[12], raw[13]]);
        let eth = EthernetHeader {
            src_mac,
            dst_mac,
            ethertype,
        };

        match ethertype {
            ETHERTYPE_IPV4 => {
                let ip_slice = &raw[ETHERNET_HEADER_LEN..];
                if ip_slice.len() < MIN_IPV4_HEADER_LEN {
                    return None;
                }

                let version = ip_slice[0] >> 4;
                if version != 4 {
                    return None;
                }

                let ihl = ((ip_slice[0] & 0x0F) as usize) * 4;
                let total_len = u16::from_be_bytes([ip_slice[2], ip_slice[3]]) as usize;
                if ihl < MIN_IPV4_HEADER_LEN || total_len < ihl || total_len > ip_slice.len() {
                    return None;
                }

                let frag_offset = u16::from_be_bytes([ip_slice[6], ip_slice[7]]) & 0x1FFF;
                let proto = ip_slice[9];
                let src_ip = Ipv4Addr::new(ip_slice[12], ip_slice[13], ip_slice[14], ip_slice[15]);
                let dst_ip = Ipv4Addr::new(ip_slice[16], ip_slice[17], ip_slice[18], ip_slice[19]);

                let ip = Ipv4Header {
                    src_ip,
                    dst_ip,
                    protocol: proto,
                    header_length: ihl,
                    total_length: total_len,
                };

                let l4_slice = &ip_slice[ihl..total_len];

                // Non-initial IPv4 fragments do not carry a Layer 4 header.
                if frag_offset != 0 {
                    return Some(PacketView::Ipv4 {
                        eth,
                        ip,
                        transport: TransportHeader::Other(proto),
                        payload: l4_slice.to_vec(),
                    });
                }

                match proto {
                    IP_PROTO_TCP => {
                        if l4_slice.len() < MIN_TCP_HEADER_LEN {
                            return None;
                        }
                        let src_port = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
                        let dst_port = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
                        let data_offset = ((l4_slice[12] >> 4) as usize) * 4;
                        if data_offset < MIN_TCP_HEADER_LEN || data_offset > l4_slice.len() {
                            return None;
                        }
                        let flags = l4_slice[13];

                        let tcp = TcpHeader {
                            src_port,
                            dst_port,
                            syn: (flags & 0x02) != 0,
                            ack: (flags & 0x10) != 0,
                            fin: (flags & 0x01) != 0,
                            rst: (flags & 0x04) != 0,
                            data_offset,
                        };
                        let payload = l4_slice[data_offset..].to_vec();
                        Some(PacketView::Ipv4 {
                            eth,
                            ip,
                            transport: TransportHeader::Tcp(tcp),
                            payload,
                        })
                    }
                    IP_PROTO_UDP => {
                        if l4_slice.len() < UDP_HEADER_LEN {
                            return None;
                        }
                        let src_port = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
                        let dst_port = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
                        let len = u16::from_be_bytes([l4_slice[4], l4_slice[5]]) as usize;
                        if len < UDP_HEADER_LEN || len > l4_slice.len() {
                            return None;
                        }
                        let payload = l4_slice[UDP_HEADER_LEN..len].to_vec();
                        Some(PacketView::Ipv4 {
                            eth,
                            ip,
                            transport: TransportHeader::Udp(UdpHeader {
                                src_port,
                                dst_port,
                                length: len,
                            }),
                            payload,
                        })
                    }
                    _ => Some(PacketView::Ipv4 {
                        eth,
                        ip,
                        transport: TransportHeader::Other(proto),
                        payload: l4_slice.to_vec(),
                    }),
                }
            }
            ETHERTYPE_ARP => {
                let arp_slice = &raw[ETHERNET_HEADER_LEN..];
                if arp_slice.len() < ARP_IPV4_ETH_LEN {
                    return None;
                }
                let htype = u16::from_be_bytes([arp_slice[0], arp_slice[1]]);
                let ptype = u16::from_be_bytes([arp_slice[2], arp_slice[3]]);
                let hlen = arp_slice[4];
                let plen = arp_slice[5];
                let opcode = u16::from_be_bytes([arp_slice[6], arp_slice[7]]);

                if htype != ARP_HTYPE_ETHERNET
                    || ptype != ARP_PTYPE_IPV4
                    || hlen != ARP_HLEN_ETHERNET
                    || plen != ARP_PLEN_IPV4
                {
                    return None;
                }
                if opcode != ARP_OP_REQUEST && opcode != ARP_OP_REPLY {
                    return None;
                }

                let mut sender_mac = [0u8; 6];
                sender_mac.copy_from_slice(&arp_slice[8..14]);
                let sender_ip =
                    Ipv4Addr::new(arp_slice[14], arp_slice[15], arp_slice[16], arp_slice[17]);
                let mut target_mac = [0u8; 6];
                target_mac.copy_from_slice(&arp_slice[18..24]);
                let target_ip =
                    Ipv4Addr::new(arp_slice[24], arp_slice[25], arp_slice[26], arp_slice[27]);

                Some(PacketView::Arp {
                    eth,
                    arp: ArpPacket {
                        opcode,
                        sender_mac,
                        sender_ip,
                        target_mac,
                        target_ip,
                    },
                })
            }
            _ => Some(PacketView::Unknown),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_ipv4_ihl_without_panicking() {
        // IHL = 15 (60 bytes), but only 20 bytes of IPv4 data exist -> previously panicked!
        let mut frame = vec![0u8; 34];
        frame[12] = 0x08;
        frame[13] = 0x00;
        frame[14] = 0x4F; // version 4, ihl 15 (60 bytes)
        frame[16] = 0x00;
        frame[17] = 20;
        assert!(PacketParser::parse(&frame).is_none());

        // IHL = 0 (0 bytes) -> invalid
        frame[14] = 0x40;
        assert!(PacketParser::parse(&frame).is_none());

        // Version = 6 inside ETHERTYPE_IPV4 -> invalid
        frame[14] = 0x65;
        assert!(PacketParser::parse(&frame).is_none());
    }

    #[test]
    fn rejects_malformed_tcp_and_udp_lengths() {
        // TCP data_offset = 0 -> invalid
        let mut tcp_frame = vec![0u8; 54];
        tcp_frame[12] = 0x08;
        tcp_frame[13] = 0x00;
        tcp_frame[14] = 0x45;
        tcp_frame[16] = 0x00;
        tcp_frame[17] = 40;
        tcp_frame[23] = IP_PROTO_TCP;
        tcp_frame[46] = 0x00; // data_offset = 0
        assert!(PacketParser::parse(&tcp_frame).is_none());

        // UDP length < 8 -> invalid
        let mut udp_frame = vec![0u8; 42];
        udp_frame[12] = 0x08;
        udp_frame[13] = 0x00;
        udp_frame[14] = 0x45;
        udp_frame[16] = 0x00;
        udp_frame[17] = 28;
        udp_frame[23] = IP_PROTO_UDP;
        udp_frame[38] = 0x00;
        udp_frame[39] = 4; // invalid UDP len < 8
        assert!(PacketParser::parse(&udp_frame).is_none());
    }

    #[test]
    fn rejects_invalid_arp_header_and_accepts_valid_arp() {
        let mut frame = vec![0u8; 42];
        frame[12] = 0x08;
        frame[13] = 0x06;
        // Missing htype/ptype/hlen/plen/opcode
        assert!(PacketParser::parse(&frame).is_none());

        // Populate valid Ethernet/IPv4 ARP Reply
        frame[14] = 0x00;
        frame[15] = 0x01;
        frame[16] = 0x08;
        frame[17] = 0x00;
        frame[18] = 6;
        frame[19] = 4;
        frame[20] = 0x00;
        frame[21] = 0x02;
        frame[22..28].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        frame[28..32].copy_from_slice(&[192, 168, 1, 1]);
        assert!(matches!(PacketParser::parse(&frame), Some(PacketView::Arp { .. })));
    }

    #[test]
    fn dns_parser_handles_valid_query_and_rejects_pointer_loop() {
        // Valid DNS query for "www.example.com" with high-bit binary TXID (0xF389)
        let mut dns = vec![
            0xF3, 0x89, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        dns.push(3);
        dns.extend_from_slice(b"www");
        dns.push(7);
        dns.extend_from_slice(b"example");
        dns.push(3);
        dns.extend_from_slice(b"com");
        dns.push(0);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let parsed = parse_dns_questions(&dns).expect("valid DNS should parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].qname_bytes(), b"www.example.com");
        assert_eq!(parsed[0].subdomain_bytes().as_deref(), Some(&b"www"[..]));

        // Self-referential DNS compression pointer loop at offset 12 -> 0xC0 0x0C
        let loop_dns = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_questions(&loop_dns).is_none());
    }
}
