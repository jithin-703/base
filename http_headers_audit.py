#!/usr/bin/env python3
"""Check a URL for essential HTTP security response headers."""

import argparse
import sys
import urllib.error
import urllib.request

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS connections (HSTS).",
    "Content-Security-Policy": "Helps prevent XSS and data injection attacks.",
    "X-Frame-Options": "Helps protect against clickjacking.",
    "X-Content-Type-Options": "Prevents MIME-type sniffing.",
    "Referrer-Policy": "Controls how much referrer info is sent.",
    "Permissions-Policy": "Restricts browser features like camera/mic.",
}


def fetch_headers(url: str, timeout: int = 10) -> dict[str, str]:
    req = urllib.request.Request(
        url,
        method="HEAD",
        headers={"User-Agent": "base-headers-audit/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {k: v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        # Still inspect headers on 4xx/5xx or fallback if HEAD isn't allowed
        if exc.code == 405:
            get_req = urllib.request.Request(
                url, headers={"User-Agent": "base-headers-audit/1.0"}
            )
            with urllib.request.urlopen(get_req, timeout=timeout) as resp:
                return {k: v for k, v in resp.headers.items()}
        return {k: v for k, v in exc.headers.items()}


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="http_headers_audit",
        description="Audit HTTP security headers for a target URL.",
    )
    parser.add_argument("url", help="Target URL (e.g., https://example.com)")
    args = parser.parse_args()

    url = args.url
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        headers = fetch_headers(url)
    except urllib.error.URLError as exc:
        print(f"Error connecting to {url}: {exc}", file=sys.stderr)
        return 1

    lower_headers = {k.lower(): v for k, v in headers.items()}
    print(f"Auditing: {url}\n")

    present = 0
    for header, desc in SECURITY_HEADERS.items():
        val = lower_headers.get(header.lower())
        if val:
            present += 1
            print(f"[PASS] {header}: {val}")
        else:
            print(f"[MISS] {header} — {desc}")

    print(f"\nScore: {present}/{len(SECURITY_HEADERS)} security headers present.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
