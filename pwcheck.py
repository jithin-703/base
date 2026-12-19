#!/usr/bin/env python3
"""CLI Password & Breach-Check Toolkit (zero external dependencies)."""

import argparse
import getpass
import hashlib
import math
import secrets
import string
import sys
import urllib.error
import urllib.request

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"

WORDLIST = [
    "anchor", "beacon", "cactus", "cipher", "comet", "copper", "crater",
    "dagger", "desert", "dragon", "ember", "falcon", "forest", "galaxy",
    "glacier", "harbor", "helmet", "horizon", "island", "jungle", "kernel",
    "lantern", "legend", "magnet", "meadow", "mirror", "nebula", "nectar",
    "orchid", "oxygen", "paddle", "pepper", "planet", "prism", "quartz",
    "quiver", "ranger", "ribbon", "rocket", "saddle", "shadow", "signal",
    "silver", "socket", "sphere", "sprint", "summit", "temple", "timber",
    "tunnel", "valley", "vector", "velvet", "vortex", "window", "wizard",
]


def generate_password(length: int = 16, symbols: bool = True) -> str:
    if length < 8:
        raise ValueError("Password length should be at least 8 characters.")
    alphabet = string.ascii_letters + string.digits
    if symbols:
        alphabet += "!@#$%^&*()-_=+[]{};:,.?"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_passphrase(words: int = 5, separator: str = "-") -> str:
    if words < 3:
        raise ValueError("Passphrase should have at least 3 words.")
    return separator.join(secrets.choice(WORDLIST) for _ in range(words))


def calculate_entropy(password: str) -> float:
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += 32
    if any(c.isspace() for c in password):
        pool += 1
    if pool == 0 or not password:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def strength_label(entropy: float) -> str:
    if entropy < 40:
        return "Weak"
    if entropy < 60:
        return "Moderate"
    if entropy < 80:
        return "Strong"
    return "Very Strong"


def check_hibp_breach(password: str) -> int:
    """Return number of times the password appears in known breaches (k-anonymity)."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    req = urllib.request.Request(
        HIBP_RANGE_URL.format(prefix=prefix),
        headers={"User-Agent": "pwcheck-cli/1.0"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = resp.read().decode("utf-8")

    for line in body.splitlines():
        if ":" not in line:
            continue
        hash_suffix, count = line.split(":", 1)
        if hash_suffix == suffix:
            return int(count.strip())
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="pwcheck",
        description="CLI password generator, entropy estimator, and HIBP breach checker.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate a strong password or passphrase.")
    gen.add_argument("-l", "--length", type=int, default=16, help="Password length (default: 16)")
    gen.add_argument("--no-symbols", action="store_true", help="Exclude special characters")
    gen.add_argument("--passphrase", action="store_true", help="Generate a word passphrase instead")
    gen.add_argument("-w", "--words", type=int, default=5, help="Word count for passphrase (default: 5)")

    st = sub.add_parser("strength", help="Check password entropy and strength (hidden input).")
    st.add_argument("--password", help="Password to test (avoid in shared shells; omit for prompt).")

    br = sub.add_parser("breach", help="Check if a password appears in known breaches via HIBP k-anonymity.")
    br.add_argument("--password", help="Password to check (omit for hidden prompt).")

    args = parser.parse_args()

    if args.command == "generate":
        if args.passphrase:
            pw = generate_passphrase(words=args.words)
        else:
            pw = generate_password(length=args.length, symbols=not args.no_symbols)
        entropy = calculate_entropy(pw)
        print(f"Generated: {pw}")
        print(f"Entropy:   {entropy} bits ({strength_label(entropy)})")
        return 0

    password = args.password if args.password is not None else getpass.getpass("Enter password: ")

    if args.command == "strength":
        entropy = calculate_entropy(password)
        print(f"Length:   {len(password)}")
        print(f"Entropy:  {entropy} bits")
        print(f"Strength: {strength_label(entropy)}")
        return 0

    if args.command == "breach":
        try:
            count = check_hibp_breach(password)
        except urllib.error.URLError as exc:
            print(f"Error contacting HIBP API: {exc}", file=sys.stderr)
            return 1
        if count > 0:
            print(f"COMPROMISED: Found {count:,} times in known data breaches.")
            return 2
        print("OK: Not found in known data breaches.")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
