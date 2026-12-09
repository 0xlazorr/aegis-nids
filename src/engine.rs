use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use thiserror::Error;

use crate::alert::{SecurityAlert, Severity};
use crate::entropy::{shannon_entropy, shannon_entropy_bytes};
use crate::packet::{
    parse_dns_questions, ArpPacket, EthernetHeader, PacketView, TcpHeader, TransportHeader,
    UdpHeader,
};

const PRUNE_INTERVAL_SECS: u64 = 1;
const TCP_SESSION_TTL_SECS: u64 = 60;
const ARP_ENTRY_TTL_SECS: u64 = 300;
const ARP_FLOOD_ALERT_COOLDOWN_SECS: u64 = 10;
const DEFAULT_DNS_ENTROPY_THRESHOLD: f64 = 4.15;
const MIN_DNS_INSPECT_LEN: usize = 30;
const MAX_TCP_SESSIONS_HARD_CAP: usize = 1_000_000;

fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn is_invalid_unicast_sender_mac(mac: &[u8; 6]) -> bool {
    *mac == [0u8; 6] || (mac[0] & 0x01) != 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait,
    Closed,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpEvent {
    Syn,
    SynAck,
    Ack,
    Fin,
    FinAck,
    Rst,
    InvalidFlags,
}

impl TcpEvent {
    /// Exhaustively maps all 16 combinations of `(syn, ack, fin, rst)` into a typed FSM event.
    pub fn from_flags(syn: bool, ack: bool, fin: bool, rst: bool) -> Self {
        match (syn, ack, fin, rst) {
            (true, false, false, false) => TcpEvent::Syn,
            (true, true, false, false) => TcpEvent::SynAck,
            (false, true, false, false) => TcpEvent::Ack,
            (false, false, true, false) => TcpEvent::Fin,
            (false, true, true, false) => TcpEvent::FinAck,
            (false, false, false, true) | (false, true, false, true) => TcpEvent::Rst,
            _ => TcpEvent::InvalidFlags,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TcpTransitionError {
    #[error("illegal TCP flag combination observed in state {state:?}")]
    IllegalFlags { state: TcpState },
    #[error("invalid TCP transition from {from:?} on event {event:?}")]
    InvalidTransition { from: TcpState, event: TcpEvent },
}

#[derive(Debug, Clone)]
pub struct TcpConnectionStateMachine {
    state: TcpState,
    last_seen: Instant,
    syn_count: u32,
}

impl Default for TcpConnectionStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpConnectionStateMachine {
    pub fn new() -> Self {
        Self::with_timestamp(Instant::now())
    }

    pub fn with_timestamp(now: Instant) -> Self {
        Self {
            state: TcpState::Listen,
            last_seen: now,
            syn_count: 0,
        }
    }

    pub fn state(&self) -> TcpState {
        self.state
    }

    pub fn last_seen(&self) -> Instant {
        self.last_seen
    }

    pub fn syn_count(&self) -> u32 {
        self.syn_count
    }

    /// Applies a validated TCP event through the explicit transition table.
    pub fn apply_event(
        &mut self,
        event: TcpEvent,
        now: Instant,
    ) -> Result<TcpState, TcpTransitionError> {
        match (self.state, event) {
            (state, TcpEvent::InvalidFlags) => Err(TcpTransitionError::IllegalFlags { state }),
            (_, TcpEvent::Rst) => {
                self.state = TcpState::Reset;
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::Listen, TcpEvent::Syn) => {
                self.syn_count = self.syn_count.saturating_add(1);
                self.state = TcpState::SynSent;
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::SynSent, TcpEvent::Syn) => {
                self.syn_count = self.syn_count.saturating_add(1);
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::SynSent, TcpEvent::SynAck) => {
                self.state = TcpState::SynReceived;
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::SynReceived, TcpEvent::Syn) => {
                self.syn_count = self.syn_count.saturating_add(1);
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::SynReceived, TcpEvent::SynAck) => {
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::SynReceived, TcpEvent::Ack) => {
                self.state = TcpState::Established;
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::SynReceived, TcpEvent::Fin | TcpEvent::FinAck) => {
                self.state = TcpState::FinWait;
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::Established, TcpEvent::Ack) => {
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::Established, TcpEvent::Fin | TcpEvent::FinAck) => {
                self.state = TcpState::FinWait;
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::FinWait, TcpEvent::Ack | TcpEvent::Fin | TcpEvent::FinAck) => {
                self.state = TcpState::Closed;
                self.last_seen = now;
                Ok(self.state)
            }
            (TcpState::Closed | TcpState::Reset, TcpEvent::Syn) => {
                self.syn_count = 1;
                self.state = TcpState::SynSent;
                self.last_seen = now;
                Ok(self.state)
            }
            (from, ev) => Err(TcpTransitionError::InvalidTransition { from, event: ev }),
        }
    }

    /// Transitions the TCP state machine from raw header flags, returning the resulting state.
    pub fn transition(&mut self, syn: bool, ack: bool, fin: bool, rst: bool) -> TcpState {
        let event = TcpEvent::from_flags(syn, ack, fin, rst);
        let _ = self.apply_event(event, Instant::now());
        self.state
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArpBindingState {
    Observed,
    Verified,
    Contested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArpObservationOutcome {
    Learned,
    Confirmed,
    SpoofingDetected {
        trusted_mac: [u8; 6],
        spoofed_mac: [u8; 6],
    },
}

#[derive(Debug, Clone)]
pub struct ArpBindingStateMachine {
    state: ArpBindingState,
    trusted_mac: [u8; 6],
    conflicting_mac: Option<[u8; 6]>,
    last_seen: Instant,
    observations: u64,
    conflicts: u64,
}

impl ArpBindingStateMachine {
    pub fn new(mac: [u8; 6], now: Instant) -> Self {
        Self {
            state: ArpBindingState::Observed,
            trusted_mac: mac,
            conflicting_mac: None,
            last_seen: now,
            observations: 1,
            conflicts: 0,
        }
    }

    pub fn state(&self) -> ArpBindingState {
        self.state
    }

    pub fn trusted_mac(&self) -> [u8; 6] {
        self.trusted_mac
    }

    pub fn conflicting_mac(&self) -> Option<[u8; 6]> {
        self.conflicting_mac
    }

    pub fn last_seen(&self) -> Instant {
        self.last_seen
    }

    pub fn observations(&self) -> u64 {
        self.observations
    }

    pub fn conflicts(&self) -> u64 {
        self.conflicts
    }

    /// Evaluates a subsequent ARP observation for this IP without overwriting the trusted MAC.
    pub fn observe(&mut self, sender_mac: [u8; 6], now: Instant) -> ArpObservationOutcome {
        self.last_seen = now;
        match (self.state, sender_mac == self.trusted_mac) {
            (ArpBindingState::Observed, true) => {
                self.observations = self.observations.saturating_add(1);
                self.state = ArpBindingState::Verified;
                ArpObservationOutcome::Confirmed
            }
            (ArpBindingState::Verified | ArpBindingState::Contested, true) => {
                self.observations = self.observations.saturating_add(1);
                ArpObservationOutcome::Confirmed
            }
            (
                ArpBindingState::Observed
                | ArpBindingState::Verified
                | ArpBindingState::Contested,
                false,
            ) => {
                self.state = ArpBindingState::Contested;
                self.conflicting_mac = Some(sender_mac);
                self.conflicts = self.conflicts.saturating_add(1);
                ArpObservationOutcome::SpoofingDetected {
                    trusted_mac: self.trusted_mac,
                    spoofed_mac: sender_mac,
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanState {
    Monitoring,
    Alerted,
}

#[derive(Debug, Clone)]
pub struct HostScanStateMachine {
    state: ScanState,
    window_start: Instant,
    last_seen: Instant,
    probed_targets: HashSet<(Ipv4Addr, u16)>,
}

impl HostScanStateMachine {
    pub fn new(now: Instant) -> Self {
        Self {
            state: ScanState::Monitoring,
            window_start: now,
            last_seen: now,
            probed_targets: HashSet::new(),
        }
    }

    pub fn state(&self) -> ScanState {
        self.state
    }

    pub fn last_seen(&self) -> Instant {
        self.last_seen
    }

    pub fn probed_count(&self) -> usize {
        self.probed_targets.len()
    }

    pub fn is_expired(&self, now: Instant, window: Duration) -> bool {
        now.saturating_duration_since(self.last_seen) > window
    }

    /// Records a half-open SYN target and returns `Some(count)` upon transitioning to `Alerted`.
    pub fn record_syn(
        &mut self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        now: Instant,
        window: Duration,
        threshold: usize,
    ) -> Option<usize> {
        let effective_threshold = threshold.max(1);
        if now.saturating_duration_since(self.window_start) > window {
            self.window_start = now;
            self.probed_targets.clear();
            self.state = ScanState::Monitoring;
        }
        self.last_seen = now;

        match self.state {
            ScanState::Monitoring => {
                if self.probed_targets.len() < effective_threshold {
                    self.probed_targets.insert((dst_ip, dst_port));
                }
                if self.probed_targets.len() >= effective_threshold {
                    let count = self.probed_targets.len();
                    self.state = ScanState::Alerted;
                    self.probed_targets.clear();
                    Some(count)
                } else {
                    None
                }
            }
            ScanState::Alerted => None,
        }
    }

    /// Removes a target once a full 3-way TCP handshake reaches `Established`.
    pub fn clear_completed_target(&mut self, dst_ip: Ipv4Addr, dst_port: u16) {
        if self.state == ScanState::Monitoring {
            self.probed_targets.remove(&(dst_ip, dst_port));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    addr_a: Ipv4Addr,
    port_a: u16,
    addr_b: Ipv4Addr,
    port_b: u16,
}

impl FlowKey {
    fn canonical(src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> Self {
        if (src_ip, src_port) <= (dst_ip, dst_port) {
            Self {
                addr_a: src_ip,
                port_a: src_port,
                addr_b: dst_ip,
                port_b: dst_port,
            }
        } else {
            Self {
                addr_a: dst_ip,
                port_a: dst_port,
                addr_b: src_ip,
                port_b: src_port,
            }
        }
    }
}

struct TrackedTcpSession {
    id: u64,
    fsm: TcpConnectionStateMachine,
    initiator_ip: Ipv4Addr,
    responder_ip: Ipv4Addr,
    responder_port: u16,
}

struct TrackedScanHost {
    id: u64,
    fsm: HostScanStateMachine,
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub scan_threshold_ports: usize,
    pub scan_window_secs: u64,
    pub dns_entropy_threshold: f64,
    pub max_tracked_hosts: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            scan_threshold_ports: 15,
            scan_window_secs: 5,
            dns_entropy_threshold: DEFAULT_DNS_ENTROPY_THRESHOLD,
            max_tracked_hosts: 10_000,
        }
    }
}

pub struct DetectionEngine {
    config: EngineConfig,
    arp_table: HashMap<Ipv4Addr, ArpBindingStateMachine>,
    syn_tracker: HashMap<Ipv4Addr, TrackedScanHost>,
    syn_tracker_order: VecDeque<(Ipv4Addr, u64)>,
    tcp_sessions: HashMap<FlowKey, TrackedTcpSession>,
    tcp_sessions_order: VecDeque<(FlowKey, u64)>,
    next_entry_id: u64,
    last_prune: Instant,
    last_arp_prune: Instant,
    last_arp_flood_alert: Option<Instant>,
}

impl DetectionEngine {
    pub fn new(config: EngineConfig) -> Self {
        let now = Instant::now();
        Self {
            config,
            arp_table: HashMap::new(),
            syn_tracker: HashMap::new(),
            syn_tracker_order: VecDeque::new(),
            tcp_sessions: HashMap::new(),
            tcp_sessions_order: VecDeque::new(),
            next_entry_id: 1,
            last_prune: now,
            last_arp_prune: now,
            last_arp_flood_alert: None,
        }
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.wrapping_add(1);
        id
    }

    fn max_tracked_hosts(&self) -> usize {
        self.config.max_tracked_hosts.max(1)
    }

    fn max_tcp_sessions(&self) -> usize {
        self.max_tracked_hosts()
            .saturating_mul(4)
            .min(MAX_TCP_SESSIONS_HARD_CAP)
            .max(1)
    }

    fn scan_threshold(&self) -> usize {
        self.config.scan_threshold_ports.max(1)
    }

    fn scan_window(&self) -> Duration {
        Duration::from_secs(self.config.scan_window_secs.max(1))
    }

    fn dns_entropy_threshold(&self) -> f64 {
        let t = self.config.dns_entropy_threshold;
        if t.is_finite() && t > 0.0 {
            t
        } else {
            DEFAULT_DNS_ENTROPY_THRESHOLD
        }
    }

    /// Periodically prunes stale connections, scan windows, and expired ARP bindings.
    /// Throttled to at most once per `PRUNE_INTERVAL_SECS` to prevent O(N) per-packet CPU DoS.
    fn maybe_prune_stale_records(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_prune) < Duration::from_secs(PRUNE_INTERVAL_SECS)
        {
            return;
        }
        self.last_prune = now;
        self.last_arp_prune = now;

        let scan_window = self.scan_window();
        let tcp_ttl = Duration::from_secs(TCP_SESSION_TTL_SECS);
        let arp_ttl = Duration::from_secs(ARP_ENTRY_TTL_SECS);

        self.syn_tracker
            .retain(|_, tracked| !tracked.fsm.is_expired(now, scan_window));
        self.tcp_sessions.retain(|_, session| {
            now.saturating_duration_since(session.fsm.last_seen()) <= tcp_ttl
                && !matches!(session.fsm.state(), TcpState::Closed | TcpState::Reset)
        });
        self.arp_table
            .retain(|_, binding| now.saturating_duration_since(binding.last_seen()) <= arp_ttl);

        let syn_map = &self.syn_tracker;
        self.syn_tracker_order
            .retain(|(ip, id)| syn_map.get(ip).map(|e| e.id == *id).unwrap_or(false));

        let tcp_map = &self.tcp_sessions;
        self.tcp_sessions_order
            .retain(|(k, id)| tcp_map.get(k).map(|s| s.id == *id).unwrap_or(false));
    }

    fn evict_tcp_sessions_if_full(&mut self) {
        let max_sessions = self.max_tcp_sessions();
        while self.tcp_sessions.len() >= max_sessions {
            match self.tcp_sessions_order.pop_front() {
                Some((oldest_key, expected_id)) => {
                    let is_current = self
                        .tcp_sessions
                        .get(&oldest_key)
                        .map(|s| s.id == expected_id)
                        .unwrap_or(false);
                    if is_current {
                        self.tcp_sessions.remove(&oldest_key);
                    }
                }
                None => break,
            }
        }
    }

    fn compact_tcp_sessions_order_if_needed(&mut self) {
        let limit = self.max_tcp_sessions().saturating_mul(2);
        if self.tcp_sessions_order.len() > limit {
            let tcp_map = &self.tcp_sessions;
            self.tcp_sessions_order
                .retain(|(k, id)| tcp_map.get(k).map(|s| s.id == *id).unwrap_or(false));
        }
    }

    fn evict_syn_tracker_if_full(&mut self) {
        let max_hosts = self.max_tracked_hosts();
        while self.syn_tracker.len() >= max_hosts {
            match self.syn_tracker_order.pop_front() {
                Some((oldest_ip, expected_id)) => {
                    let is_current = self
                        .syn_tracker
                        .get(&oldest_ip)
                        .map(|e| e.id == expected_id)
                        .unwrap_or(false);
                    if is_current {
                        self.syn_tracker.remove(&oldest_ip);
                    }
                }
                None => break,
            }
        }
    }

    fn compact_syn_tracker_order_if_needed(&mut self) {
        let limit = self.max_tracked_hosts().saturating_mul(2);
        if self.syn_tracker_order.len() > limit {
            let syn_map = &self.syn_tracker;
            self.syn_tracker_order
                .retain(|(ip, id)| syn_map.get(ip).map(|e| e.id == *id).unwrap_or(false));
        }
    }

    pub fn inspect(&mut self, packet: &PacketView) -> Vec<SecurityAlert> {
        let now = Instant::now();
        let mut alerts = Vec::new();
        self.maybe_prune_stale_records(now);

        match packet {
            PacketView::Arp { eth, arp } => {
                self.handle_arp(eth, arp, now, &mut alerts);
            }
            PacketView::Ipv4 {
                ip,
                transport,
                payload,
                ..
            } => match transport {
                TransportHeader::Tcp(tcp) => {
                    self.handle_tcp(ip.src_ip, ip.dst_ip, tcp, now, &mut alerts);
                }
                TransportHeader::Udp(udp) => {
                    self.handle_udp(ip.src_ip, ip.dst_ip, udp, payload, &mut alerts);
                }
                TransportHeader::Other(_) => {}
            },
            PacketView::Unknown => {}
        }

        alerts
    }

    fn handle_arp(
        &mut self,
        eth: &EthernetHeader,
        arp: &ArpPacket,
        now: Instant,
        alerts: &mut Vec<SecurityAlert>,
    ) {
        // RFC 5227 ARP probes use 0.0.0.0 as sender IP for Duplicate Address Detection.
        if arp.sender_ip == Ipv4Addr::UNSPECIFIED {
            return;
        }

        if is_invalid_unicast_sender_mac(&arp.sender_mac) {
            let mac_str = format_mac(&arp.sender_mac);
            alerts.push(SecurityAlert::new(
                "SEC-ARP-002",
                "Malformed / Forged ARP Sender MAC Detected",
                Severity::High,
                &arp.sender_ip.to_string(),
                &mac_str,
                &format!(
                    "ARP packet for {} advertised invalid non-unicast sender MAC {}",
                    arp.sender_ip, mac_str
                ),
            ));
            return;
        }

        if eth.src_mac != [0u8; 6] && eth.src_mac != arp.sender_mac {
            let eth_mac_str = format_mac(&eth.src_mac);
            let arp_mac_str = format_mac(&arp.sender_mac);
            alerts.push(SecurityAlert::new(
                "SEC-ARP-003",
                "ARP / Ethernet Source MAC Mismatch Detected",
                Severity::High,
                &eth_mac_str,
                &arp.sender_ip.to_string(),
                &format!(
                    "Ethernet source MAC {} does not match ARP sender MAC {} for IP {}",
                    eth_mac_str, arp_mac_str, arp.sender_ip
                ),
            ));
            if !self.arp_table.contains_key(&arp.sender_ip) {
                return;
            }
        }

        if let Some(binding) = self.arp_table.get_mut(&arp.sender_ip) {
            if let ArpObservationOutcome::SpoofingDetected {
                trusted_mac,
                spoofed_mac,
            } = binding.observe(arp.sender_mac, now)
            {
                let trusted_str = format_mac(&trusted_mac);
                let spoofed_str = format_mac(&spoofed_mac);
                alerts.push(SecurityAlert::new(
                    "SEC-ARP-001",
                    "ARP Spoofing / Poisoning Detected",
                    Severity::Critical,
                    &arp.sender_ip.to_string(),
                    &spoofed_str,
                    &format!(
                        "IP address {} changed hardware address binding from {} to {}",
                        arp.sender_ip, trusted_str, spoofed_str
                    ),
                ));
            }
            return;
        }

        // Enforce strict capacity bound without wiping existing trusted bindings.
        let max_hosts = self.max_tracked_hosts();
        if self.arp_table.len() >= max_hosts
            && now.saturating_duration_since(self.last_arp_prune)
                >= Duration::from_secs(PRUNE_INTERVAL_SECS)
        {
            self.last_arp_prune = now;
            let arp_ttl = Duration::from_secs(ARP_ENTRY_TTL_SECS);
            self.arp_table
                .retain(|_, binding| now.saturating_duration_since(binding.last_seen()) <= arp_ttl);
        }

        if self.arp_table.len() >= max_hosts {
            let should_alert = match self.last_arp_flood_alert {
                Some(prev) => {
                    now.saturating_duration_since(prev)
                        >= Duration::from_secs(ARP_FLOOD_ALERT_COOLDOWN_SECS)
                }
                None => true,
            };
            if should_alert {
                self.last_arp_flood_alert = Some(now);
                alerts.push(SecurityAlert::new(
                    "SEC-ARP-004",
                    "ARP Table Capacity Exhausted / Potential ARP Flood",
                    Severity::High,
                    &arp.sender_ip.to_string(),
                    &format_mac(&arp.sender_mac),
                    &format!(
                        "ARP table reached hard cap of {} active bindings; preserving existing bindings against flush attack",
                        max_hosts
                    ),
                ));
            }
            return;
        }

        self.arp_table.insert(
            arp.sender_ip,
            ArpBindingStateMachine::new(arp.sender_mac, now),
        );
    }

    fn handle_tcp(
        &mut self,
        ip_src: Ipv4Addr,
        ip_dst: Ipv4Addr,
        tcp: &TcpHeader,
        now: Instant,
        alerts: &mut Vec<SecurityAlert>,
    ) {
        let event = TcpEvent::from_flags(tcp.syn, tcp.ack, tcp.fin, tcp.rst);
        if event == TcpEvent::InvalidFlags {
            alerts.push(SecurityAlert::new(
                "SEC-TCP-004",
                "Anomalous TCP Flag Combination Detected",
                Severity::Medium,
                &ip_src.to_string(),
                &ip_dst.to_string(),
                &format!(
                    "Illegal TCP flags observed targeting port {} (syn={}, ack={}, fin={}, rst={})",
                    tcp.dst_port, tcp.syn, tcp.ack, tcp.fin, tcp.rst
                ),
            ));
            return;
        }

        let flow_key = FlowKey::canonical(ip_src, tcp.src_port, ip_dst, tcp.dst_port);

        let existing_outcome = if let Some(session) = self.tcp_sessions.get_mut(&flow_key) {
            let prev = session.fsm.state();
            let res = session.fsm.apply_event(event, now);
            let info = (
                session.initiator_ip,
                session.responder_ip,
                session.responder_port,
            );
            Some((prev, res, info))
        } else {
            None
        };

        match existing_outcome {
            Some((prev_state, Ok(new_state), (init_ip, resp_ip, resp_port))) => match new_state {
                TcpState::Established if prev_state != TcpState::Established => {
                    if let Some(tracked) = self.syn_tracker.get_mut(&init_ip) {
                        tracked.fsm.clear_completed_target(resp_ip, resp_port);
                    }
                }
                TcpState::Closed | TcpState::Reset => {
                    self.tcp_sessions.remove(&flow_key);
                }
                TcpState::SynSent if event == TcpEvent::Syn => {
                    self.record_syn_probe(ip_src, ip_dst, tcp.dst_port, now, alerts);
                }
                _ => {}
            },
            Some((_, Err(_), _)) => {}
            None if event == TcpEvent::Syn => {
                self.evict_tcp_sessions_if_full();
                let mut fsm = TcpConnectionStateMachine::with_timestamp(now);
                let _ = fsm.apply_event(TcpEvent::Syn, now);
                let id = self.next_id();
                self.tcp_sessions.insert(
                    flow_key,
                    TrackedTcpSession {
                        id,
                        fsm,
                        initiator_ip: ip_src,
                        responder_ip: ip_dst,
                        responder_port: tcp.dst_port,
                    },
                );
                self.tcp_sessions_order.push_back((flow_key, id));
                self.compact_tcp_sessions_order_if_needed();
                self.record_syn_probe(ip_src, ip_dst, tcp.dst_port, now, alerts);
            }
            None => {}
        }
    }

    fn record_syn_probe(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        now: Instant,
        alerts: &mut Vec<SecurityAlert>,
    ) {
        let window = self.scan_window();
        let threshold = self.scan_threshold();

        if !self.syn_tracker.contains_key(&src_ip) {
            self.evict_syn_tracker_if_full();
            let id = self.next_id();
            self.syn_tracker.insert(
                src_ip,
                TrackedScanHost {
                    id,
                    fsm: HostScanStateMachine::new(now),
                },
            );
            self.syn_tracker_order.push_back((src_ip, id));
            self.compact_syn_tracker_order_if_needed();
        }

        if let Some(tracked) = self.syn_tracker.get_mut(&src_ip) {
            if let Some(probed_count) =
                tracked
                    .fsm
                    .record_syn(dst_ip, dst_port, now, window, threshold)
            {
                alerts.push(SecurityAlert::new(
                    "SEC-SCAN-002",
                    "TCP Port Sweep / Half-Open SYN Scan",
                    Severity::High,
                    &src_ip.to_string(),
                    &dst_ip.to_string(),
                    &format!(
                        "Host probed {} unique destination endpoints within {}s window",
                        probed_count,
                        window.as_secs()
                    ),
                ));
            }
        }
    }

    fn handle_udp(
        &self,
        ip_src: Ipv4Addr,
        ip_dst: Ipv4Addr,
        udp: &UdpHeader,
        payload: &[u8],
        alerts: &mut Vec<SecurityAlert>,
    ) {
        if udp.dst_port != 53 && udp.src_port != 53 {
            return;
        }

        let threshold = self.dns_entropy_threshold();

        if let Some(questions) = parse_dns_questions(payload) {
            let mut max_match: Option<(f64, usize)> = None;

            for question in &questions {
                let qname = question.qname_bytes();
                Self::evaluate_dns_candidate(&qname, threshold, &mut max_match);

                if let Some(subdomain) = question.subdomain_bytes() {
                    Self::evaluate_dns_candidate(&subdomain, threshold, &mut max_match);
                }

                for label in &question.labels {
                    Self::evaluate_dns_candidate(label, threshold, &mut max_match);
                }
            }

            if let Some((entropy, len)) = max_match {
                alerts.push(SecurityAlert::new(
                    "SEC-DNS-003",
                    "DNS Covert Channel / Data Exfiltration",
                    Severity::Critical,
                    &ip_src.to_string(),
                    &ip_dst.to_string(),
                    &format!(
                        "High Shannon entropy detected in DNS query domain (entropy={:.2}, len={})",
                        entropy, len
                    ),
                ));
            }
            return;
        }

        // Fallback for synthetic plain-text UDP/53 payloads (non-RFC-1035 wire frames).
        if let Ok(dns_text) = std::str::from_utf8(payload) {
            if dns_text.len() > MIN_DNS_INSPECT_LEN && !dns_text.bytes().any(|b| b == 0) {
                let entropy = shannon_entropy(dns_text);
                if entropy >= threshold {
                    alerts.push(SecurityAlert::new(
                        "SEC-DNS-003",
                        "DNS Covert Channel / Data Exfiltration",
                        Severity::Critical,
                        &ip_src.to_string(),
                        &ip_dst.to_string(),
                        &format!(
                            "High Shannon entropy detected in DNS query payload (entropy={:.2}, len={})",
                            entropy,
                            dns_text.len()
                        ),
                    ));
                }
            }
        }
    }

    fn evaluate_dns_candidate(
        candidate: &[u8],
        threshold: f64,
        best: &mut Option<(f64, usize)>,
    ) {
        if candidate.len() <= MIN_DNS_INSPECT_LEN {
            return;
        }
        let entropy = shannon_entropy_bytes(candidate);
        if entropy >= threshold {
            let replace = match *best {
                Some((prev_entropy, _)) => entropy > prev_entropy,
                None => true,
            };
            if replace {
                *best = Some((entropy, candidate.len()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{
        ARP_OP_REPLY, ETHERTYPE_ARP, ETHERTYPE_IPV4, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Header,
    };

    fn make_arp_packet(sender_ip: Ipv4Addr, sender_mac: [u8; 6]) -> PacketView {
        PacketView::Arp {
            eth: EthernetHeader {
                src_mac: sender_mac,
                dst_mac: [0xff; 6],
                ethertype: ETHERTYPE_ARP,
            },
            arp: ArpPacket {
                opcode: ARP_OP_REPLY,
                sender_mac,
                sender_ip,
                target_mac: [0u8; 6],
                target_ip: sender_ip,
            },
        }
    }

    fn make_tcp_packet(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        syn: bool,
        ack: bool,
        fin: bool,
        rst: bool,
    ) -> PacketView {
        PacketView::Ipv4 {
            eth: EthernetHeader {
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                dst_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
                ethertype: ETHERTYPE_IPV4,
            },
            ip: Ipv4Header {
                src_ip,
                dst_ip,
                protocol: IP_PROTO_TCP,
                header_length: 20,
                total_length: 40,
            },
            transport: TransportHeader::Tcp(TcpHeader {
                src_port,
                dst_port,
                syn,
                ack,
                fin,
                rst,
                data_offset: 20,
            }),
            payload: Vec::new(),
        }
    }

    fn make_dns_query_packet(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        txid: u16,
        labels: &[&[u8]],
    ) -> PacketView {
        let mut dns = Vec::new();
        dns.extend_from_slice(&txid.to_be_bytes());
        dns.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in labels {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label);
        }
        dns.push(0);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let udp_len = 8 + dns.len();
        PacketView::Ipv4 {
            eth: EthernetHeader {
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                dst_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
                ethertype: ETHERTYPE_IPV4,
            },
            ip: Ipv4Header {
                src_ip,
                dst_ip,
                protocol: IP_PROTO_UDP,
                header_length: 20,
                total_length: 20 + udp_len,
            },
            transport: TransportHeader::Udp(UdpHeader {
                src_port: 53000,
                dst_port: 53,
                length: udp_len,
            }),
            payload: dns,
        }
    }

    #[test]
    fn tcp_fsm_enforces_full_handshake_and_rejects_illegal_flags() {
        let mut fsm = TcpConnectionStateMachine::new();
        let now = Instant::now();
        assert_eq!(fsm.state(), TcpState::Listen);
        assert_eq!(fsm.apply_event(TcpEvent::Syn, now), Ok(TcpState::SynSent));
        assert_eq!(
            fsm.apply_event(TcpEvent::SynAck, now),
            Ok(TcpState::SynReceived)
        );
        assert_eq!(
            fsm.apply_event(TcpEvent::Ack, now),
            Ok(TcpState::Established)
        );
        assert!(matches!(
            fsm.apply_event(TcpEvent::InvalidFlags, now),
            Err(TcpTransitionError::IllegalFlags {
                state: TcpState::Established
            })
        ));
        assert_eq!(fsm.state(), TcpState::Established);
        assert_eq!(
            fsm.apply_event(TcpEvent::FinAck, now),
            Ok(TcpState::FinWait)
        );
        assert_eq!(fsm.apply_event(TcpEvent::Ack, now), Ok(TcpState::Closed));
    }

    #[test]
    fn arp_table_preserves_trusted_mac_and_resists_flush_attack() {
        let mut engine = DetectionEngine::new(EngineConfig {
            max_tracked_hosts: 3,
            ..EngineConfig::default()
        });
        let gw_ip = Ipv4Addr::new(192, 168, 1, 1);
        let gw_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let attacker_mac = [0x66, 0x66, 0x66, 0x66, 0x66, 0x66];

        assert!(engine.inspect(&make_arp_packet(gw_ip, gw_mac)).is_empty());

        // Flood beyond max_tracked_hosts with random IPs
        for host in 2u8..=10u8 {
            let pkt = make_arp_packet(Ipv4Addr::new(192, 168, 1, host), [0x02, 0, 0, 0, 0, host]);
            let _ = engine.inspect(&pkt);
        }
        assert!(engine.arp_table.len() <= 3);

        // Gateway binding MUST still be preserved and catch spoofing!
        let poison_alerts = engine.inspect(&make_arp_packet(gw_ip, attacker_mac));
        assert!(poison_alerts.iter().any(|a| a.rule_id == "SEC-ARP-001"));

        // Legitimate gateway replying afterwards MUST NOT trigger a false positive!
        let legit_alerts = engine.inspect(&make_arp_packet(gw_ip, gw_mac));
        assert!(legit_alerts.is_empty());
    }

    #[test]
    fn detects_vertical_and_horizontal_syn_scans_and_caps_memory() {
        let mut engine = DetectionEngine::new(EngineConfig {
            scan_threshold_ports: 5,
            scan_window_secs: 5,
            max_tracked_hosts: 4,
            ..EngineConfig::default()
        });

        let attacker = Ipv4Addr::new(10, 0, 0, 99);
        let mut detected_vertical = false;
        for port in 1000u16..1010u16 {
            let pkt = make_tcp_packet(
                attacker,
                40000 + port,
                Ipv4Addr::new(10, 0, 0, 1),
                port,
                true,
                false,
                false,
                false,
            );
            let alerts = engine.inspect(&pkt);
            if alerts.iter().any(|a| a.rule_id == "SEC-SCAN-002") {
                detected_vertical = true;
            }
        }
        assert!(detected_vertical);

        // Horizontal scan: same port (22) across 5 distinct destination hosts
        let horiz_attacker = Ipv4Addr::new(10, 0, 0, 100);
        let mut detected_horizontal = false;
        for host in 1u8..=5u8 {
            let pkt = make_tcp_packet(
                horiz_attacker,
                45000 + u16::from(host),
                Ipv4Addr::new(10, 0, 1, host),
                22,
                true,
                false,
                false,
                false,
            );
            let alerts = engine.inspect(&pkt);
            if alerts.iter().any(|a| a.rule_id == "SEC-SCAN-002") {
                detected_horizontal = true;
            }
        }
        assert!(detected_horizontal);

        // Illegal TCP flag combination (SYN+FIN) must alert without leaking a session
        let illegal_pkt = make_tcp_packet(
            Ipv4Addr::new(10, 0, 0, 101),
            55555,
            Ipv4Addr::new(10, 0, 0, 1),
            80,
            true,
            false,
            true,
            false,
        );
        let illegal_alerts = engine.inspect(&illegal_pkt);
        assert!(illegal_alerts.iter().any(|a| a.rule_id == "SEC-TCP-004"));

        // Verify strict memory bounds under spoofed SYN flood
        for idx in 1u16..50u16 {
            let src = Ipv4Addr::new(172, 16, (idx >> 8) as u8, (idx & 0xff) as u8);
            let pkt = make_tcp_packet(
                src,
                12345,
                Ipv4Addr::new(10, 0, 0, 2),
                80,
                true,
                false,
                false,
                false,
            );
            let _ = engine.inspect(&pkt);
        }
        assert!(engine.syn_tracker.len() <= 4);
        assert!(engine.tcp_sessions.len() <= 16);
    }

    #[test]
    fn completed_tcp_handshakes_do_not_false_positive_as_syn_scan() {
        let mut engine = DetectionEngine::new(EngineConfig {
            scan_threshold_ports: 3,
            scan_window_secs: 5,
            ..EngineConfig::default()
        });
        let client = Ipv4Addr::new(10, 0, 2, 10);
        let server = Ipv4Addr::new(10, 0, 2, 20);

        for port in 8000u16..8006u16 {
            let syn = make_tcp_packet(client, 50000 + port, server, port, true, false, false, false);
            let syn_ack = make_tcp_packet(server, port, client, 50000 + port, true, true, false, false);
            let ack = make_tcp_packet(client, 50000 + port, server, port, false, true, false, false);
            let fin_ack = make_tcp_packet(client, 50000 + port, server, port, false, true, true, false);
            let final_ack = make_tcp_packet(server, port, client, 50000 + port, false, true, false, false);

            assert!(engine.inspect(&syn).is_empty());
            assert!(engine.inspect(&syn_ack).is_empty());
            assert!(engine.inspect(&ack).is_empty());
            assert!(engine.inspect(&fin_ack).is_empty());
            assert!(engine.inspect(&final_ack).is_empty());
        }
        assert!(engine.tcp_sessions.is_empty());
    }

    #[test]
    fn detects_dns_exfiltration_with_binary_txid_and_ignores_benign_queries() {
        let mut engine = DetectionEngine::new(EngineConfig::default());
        let client = Ipv4Addr::new(10, 0, 0, 5);
        let resolver = Ipv4Addr::new(8, 8, 8, 8);

        let benign = make_dns_query_packet(client, resolver, 0xF389, &[b"www", b"example", b"com"]);
        assert!(engine.inspect(&benign).is_empty());

        let exfil = make_dns_query_packet(
            client,
            resolver,
            0xF389,
            &[b"a9f3k2m8x4q7w1z5v6n0b3c8d2e7h4j9", b"exfil", b"example", b"com"],
        );
        let alerts = engine.inspect(&exfil);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "SEC-DNS-003");
        assert_eq!(alerts[0].severity, Severity::Critical);
    }
}
