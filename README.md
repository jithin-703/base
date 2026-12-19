# base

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
