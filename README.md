# cyber-cli-base

A central hub for cybersecurity scripts, labs, research notes, and open-source tools focused on strengthening defensive security and contributing to public safety.

## Focus Areas
- **Digital Forensics & Incident Response (DFIR):** Disk analysis, artifact extraction, and investigative workflows.
- **Offensive & Defensive Labs:** Practical notes, methodologies, and walkthroughs from hands-on security exercises.
- **Automation & Tooling:** Scripts and utilities built to streamline security testing, monitoring, and analysis.
- **Public Safety & Awareness:** Resources aimed at identifying vulnerabilities responsibly and helping keep everyday users and systems secure.

## Structure
This repository will grow over time as new projects, write-ups, and utilities are added:
- `/scripts` — Utility and automation scripts (Python, Bash, C++)
- `/notes` — Lab write-ups, checklists, and reference material
- `/tools` — Standalone projects and security tooling

## Disclaimer
All content in this repository is intended strictly for educational purposes, authorized security testing, and defensive research. Do not use any tools or techniques against systems without explicit permission.

## Contact
Feel free to reach out or connect via [GitHub](https://github.com/jithin-703).

## Tools

### `pwcheck`
A zero-dependency Python CLI for generating strong passwords/passphrases, estimating entropy, and checking passwords against the Have I Been Pwned (HIBP) API using **k-anonymity**.

```bash
# Generate a 20-character password
python3 pwcheck.py generate -l 20

# Generate a 5-word passphrase
python3 pwcheck.py generate --passphrase -w 5

# Check password strength (hidden input)
python3 pwcheck.py strength

# Check if a password appears in known breaches
python3 pwcheck.py breach
```


### `ssh_log_audit`
Parses SSH/auth logs to surface failed password attempts, top targeted usernames, and brute-force source IPs (supports stdin or file input, plus `--json`).

```bash
python3 ssh_log_audit.py /var/log/auth.log --threshold 5
```


### `file_hash`
Computes SHA-256, SHA-512, SHA-1, or MD5 checksums for files and optionally verifies them against an expected digest.

```bash
python3 file_hash.py image.iso --algo sha256
python3 file_hash.py image.iso --expect <expected_hex_digest>
```

### `http_headers_audit`
Checks a target URL for essential HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).

```bash
python3 http_headers_audit.py [https://example.com](https://example.com)
```

### `cidr_scope`
Inspects CIDR subnets and checks whether a target IP sits inside authorized lab or engagement ranges.

```bash
python3 cidr_scope.py info 10.10.0.0/24
python3 cidr_scope.py check 10.10.0.42 10.10.0.0/24 192.168.1.0/24
```
