use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ALERT_FIELD_LEN: usize = 512;

fn sanitize_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(MAX_ALERT_FIELD_LEN));
    for ch in value.chars() {
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > MAX_ALERT_FIELD_LEN {
            break;
        }
        out.push(safe);
    }
    out
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityAlert {
    pub timestamp: u64,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub source: String,
    pub target: String,
    pub description: String,
}

impl SecurityAlert {
    pub fn new(
        rule_id: &str,
        title: &str,
        severity: Severity,
        source: &str,
        target: &str,
        description: &str,
    ) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            timestamp: ts,
            rule_id: sanitize_field(rule_id),
            title: sanitize_field(title),
            severity,
            source: sanitize_field(source),
            target: sanitize_field(target),
            description: sanitize_field(description),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_control_characters_and_bounds_length() {
        let alert = SecurityAlert::new(
            "SEC-TEST\r\n",
            "Title\x1b[31mRed",
            Severity::High,
            "10.0.0.1\0",
            "10.0.0.2",
            &"🦀".repeat(200),
        );
        assert!(!alert.rule_id.contains('\r'));
        assert!(!alert.rule_id.contains('\n'));
        assert!(!alert.title.contains('\x1b'));
        assert!(!alert.source.contains('\0'));
        assert!(alert.description.len() <= MAX_ALERT_FIELD_LEN);
        assert!(alert.description.is_char_boundary(alert.description.len()));
    }

    #[test]
    fn serializes_to_json() {
        let alert = SecurityAlert::new(
            "SEC-ARP-001",
            "ARP Spoofing",
            Severity::Critical,
            "192.168.1.1",
            "66:66:66:66:66:66",
            "MAC binding changed",
        );
        let json = serde_json::to_string(&alert).expect("alert should serialize");
        assert!(json.contains("SEC-ARP-001"));
    }
}
