# aegis-nids

Network intrusion detection system and DNS covert-channel analyzer in Rust.

## Architecture

Dissects Layer 2-4 frames in pure Rust, tracks half-open TCP SYN scans over sliding windows, monitors IP-to-MAC bindings for ARP spoofing, and scores DNS subdomains with Shannon entropy to detect data exfiltration.

## Usage

```bash
cargo run --release -- simulate --packets 50000
```

## License

MIT License. Maintained by [0xlazorr](https://github.com/0xlazorr).
