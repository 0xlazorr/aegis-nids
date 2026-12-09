use aegis_nids::packet::{
    ARP_HLEN_ETHERNET, ARP_HTYPE_ETHERNET, ARP_OP_REPLY, ARP_PLEN_IPV4, ARP_PTYPE_IPV4,
    ETHERTYPE_ARP, ETHERTYPE_IPV4, IP_PROTO_TCP, IP_PROTO_UDP,
};
use aegis_nids::{DetectionEngine, EngineConfig, PacketParser};
use clap::{Parser, Subcommand};

const MAX_PRINTED_ALERTS: usize = 25;

#[derive(Parser)]
#[command(
    author = "0xlazorr",
    version = "0.1.0",
    about = "Aegis Network Intrusion Detection Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Simulate {
        #[arg(short, long, default_value_t = 100)]
        packets: usize,
    },
}

fn build_arp_frame(
    opcode: u16,
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
) -> Vec<u8> {
    let mut frame = vec![0u8; 42];
    frame[0..6].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    frame[6..12].copy_from_slice(&sender_mac);
    frame[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
    frame[16..18].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
    frame[18] = ARP_HLEN_ETHERNET;
    frame[19] = ARP_PLEN_IPV4;
    frame[20..22].copy_from_slice(&opcode.to_be_bytes());
    frame[22..28].copy_from_slice(&sender_mac);
    frame[28..32].copy_from_slice(&sender_ip);
    frame[32..38].copy_from_slice(&target_mac);
    frame[38..42].copy_from_slice(&target_ip);
    frame
}

fn build_ipv4_tcp_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    flags: u8,
) -> Vec<u8> {
    let mut frame = vec![0u8; 54];
    frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame[14] = 0x45; // IPv4, IHL = 5 (20 bytes)
    frame[16..18].copy_from_slice(&40u16.to_be_bytes());
    frame[22] = 64;
    frame[23] = IP_PROTO_TCP;
    frame[26..30].copy_from_slice(&src_ip);
    frame[30..34].copy_from_slice(&dst_ip);
    frame[34..36].copy_from_slice(&src_port.to_be_bytes());
    frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
    frame[46] = 0x50; // TCP data offset = 5 (20 bytes)
    frame[47] = flags;
    frame
}

fn build_ipv4_udp_dns_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    txid: u16,
    labels: &[&[u8]],
) -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend_from_slice(&txid.to_be_bytes());
    dns.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in labels {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label);
    }
    dns.push(0);
    dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    let udp_len = (8 + dns.len()) as u16;
    let ip_total_len = 20u16.saturating_add(udp_len);
    let mut frame = vec![0u8; 42 + dns.len()];
    frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
    frame[22] = 64;
    frame[23] = IP_PROTO_UDP;
    frame[26..30].copy_from_slice(&src_ip);
    frame[30..34].copy_from_slice(&dst_ip);
    frame[34..36].copy_from_slice(&src_port.to_be_bytes());
    frame[36..38].copy_from_slice(&53u16.to_be_bytes());
    frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
    frame[42..].copy_from_slice(&dns);
    frame
}

fn main() {
    let cli = Cli::parse();
    let mut engine = DetectionEngine::new(EngineConfig::default());

    match cli.command {
        Commands::Simulate { packets } => {
            println!(
                "🛡️ Starting Aegis NIDS Simulation (evaluating {} packets)...",
                packets
            );

            let gw_ip = [192, 168, 1, 1];
            let gw_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
            let attacker_mac = [0x66, 0x66, 0x66, 0x66, 0x66, 0x66];

            let mut parsed_count: usize = 0;
            let mut total_alerts: usize = 0;
            let mut printed_alerts: usize = 0;

            for idx in 0..packets {
                let raw_frame = match idx {
                    0 => build_arp_frame(ARP_OP_REPLY, gw_mac, gw_ip, [0u8; 6], gw_ip),
                    1 => {
                        println!("🚨 Triggering simulated ARP Poisoning attack...");
                        build_arp_frame(ARP_OP_REPLY, attacker_mac, gw_ip, [0u8; 6], gw_ip)
                    }
                    2 => build_ipv4_udp_dns_frame(
                        [10, 0, 0, 5],
                        [8, 8, 8, 8],
                        53000,
                        0x1234,
                        &[b"www", b"example", b"com"],
                    ),
                    3 => {
                        println!("🚨 Triggering simulated DNS Covert Channel exfiltration...");
                        build_ipv4_udp_dns_frame(
                            [10, 0, 0, 5],
                            [8, 8, 8, 8],
                            53001,
                            0xF389,
                            &[
                                b"a9f3k2m8x4q7w1z5v6n0b3c8d2e7h4j9",
                                b"exfil",
                                b"example",
                                b"com",
                            ],
                        )
                    }
                    4..=23 => {
                        if idx == 4 {
                            println!("🚨 Triggering simulated Half-Open TCP SYN Port Sweep...");
                        }
                        let port = 1000u16.saturating_add((idx - 4) as u16);
                        build_ipv4_tcp_frame(
                            [10, 0, 0, 99],
                            [10, 0, 0, 1],
                            40000u16.saturating_add((idx - 4) as u16),
                            port,
                            0x02, // SYN
                        )
                    }
                    _ => {
                        // Benign completed 3-way TCP handshake cycles to benchmark throughput
                        let offset = idx - 24;
                        let cycle = offset / 5;
                        let step = offset % 5;
                        let client_port = 30000u16.wrapping_add((cycle % 20000) as u16);
                        match step {
                            0 => build_ipv4_tcp_frame(
                                [10, 0, 1, 10],
                                [10, 0, 1, 20],
                                client_port,
                                443,
                                0x02, // SYN
                            ),
                            1 => build_ipv4_tcp_frame(
                                [10, 0, 1, 20],
                                [10, 0, 1, 10],
                                443,
                                client_port,
                                0x12, // SYN+ACK
                            ),
                            2 => build_ipv4_tcp_frame(
                                [10, 0, 1, 10],
                                [10, 0, 1, 20],
                                client_port,
                                443,
                                0x10, // ACK
                            ),
                            3 => build_ipv4_tcp_frame(
                                [10, 0, 1, 10],
                                [10, 0, 1, 20],
                                client_port,
                                443,
                                0x11, // FIN+ACK
                            ),
                            _ => build_ipv4_tcp_frame(
                                [10, 0, 1, 20],
                                [10, 0, 1, 10],
                                443,
                                client_port,
                                0x10, // ACK
                            ),
                        }
                    }
                };

                if let Some(parsed) = PacketParser::parse(&raw_frame) {
                    parsed_count += 1;
                    let alerts = engine.inspect(&parsed);
                    for a in alerts {
                        total_alerts += 1;
                        if printed_alerts < MAX_PRINTED_ALERTS {
                            printed_alerts += 1;
                            println!(
                                "🚨 [ALERT] [{}] {} | Severity: {:?} | Target: {}",
                                a.rule_id, a.title, a.severity, a.target
                            );
                            println!("   ↳ {}", a.description);
                        }
                    }
                }
            }

            if total_alerts > printed_alerts {
                println!(
                    "   ... {} additional alert(s) suppressed from terminal output.",
                    total_alerts - printed_alerts
                );
            }

            println!(
                "✅ Simulation completed successfully (evaluated={}, parsed={}, alerts={}).",
                packets, parsed_count, total_alerts
            );
        }
    }
}
