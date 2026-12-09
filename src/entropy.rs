/// Computes Shannon entropy of a byte slice in bits per byte (range `[0.0, 8.0]`).
/// Random / encrypted / base64-tunneled payloads typically exhibit entropy > 4.2.
pub fn shannon_entropy_bytes(input: &[u8]) -> f64 {
    if input.is_empty() {
        return 0.0;
    }

    let mut counts = [0usize; 256];
    for &byte in input {
        counts[byte as usize] += 1;
    }

    let len = input.len() as f64;
    let mut entropy = 0.0;

    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }

    if entropy <= 0.0 {
        0.0
    } else {
        entropy
    }
}

/// Computes Shannon entropy of an input string in bits per byte.
/// Random / encrypted / base64-tunneled strings typically exhibit entropy > 4.2.
pub fn shannon_entropy(input: &str) -> f64 {
    shannon_entropy_bytes(input.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_edge_cases() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaaaaaaaa"), 0.0);
        assert!((shannon_entropy("abababab") - 1.0).abs() < 1e-12);
    }

    #[test]
    fn entropy_full_byte_alphabet() {
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let h = shannon_entropy_bytes(&all_bytes);
        assert!((h - 8.0).abs() < 1e-12);
    }

    #[test]
    fn entropy_multibyte_utf8_is_exact_bits_per_byte() {
        // Each 'é' encodes to 2 distinct UTF-8 bytes [0xC3, 0xA9], so exact byte entropy is 1.0.
        let h = shannon_entropy("éééé");
        assert!((h - 1.0).abs() < 1e-12);
    }

    #[test]
    fn entropy_separates_benign_from_tunneled_dns() {
        let benign = shannon_entropy("www.example.com");
        let tunneled = shannon_entropy("a9f3k2m8x4q7w1z5v6n0b3c8d2e7h4j9.exfil.example.com");
        assert!(benign < 4.0);
        assert!(tunneled >= 4.15);
    }
}
