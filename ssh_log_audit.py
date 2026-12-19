#!/usr/bin/env python3
"""Lightweight SSH/auth log auditor for failed logins and brute-force IPs."""

import argparse
import collections
import json
import re
import sys

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def audit_lines(lines, threshold: int = 5) -> dict:
    failed_by_ip = collections.Counter()
    failed_by_user = collections.Counter()
    accepted_by_ip = collections.Counter()

    for line in lines:
        m_fail = FAILED_RE.search(line)
        if m_fail:
            failed_by_ip[m_fail.group("ip")] += 1
            failed_by_user[m_fail.group("user")] += 1
            continue

        m_ok = ACCEPTED_RE.search(line)
        if m_ok:
            accepted_by_ip[m_ok.group("ip")] += 1

    flagged_ips = {
        ip: count for ip, count in failed_by_ip.items() if count >= threshold
    }

    return {
        "threshold": threshold,
        "total_failed": sum(failed_by_ip.values()),
        "total_accepted": sum(accepted_by_ip.values()),
        "flagged_ips": dict(
            sorted(flagged_ips.items(), key=lambda x: x[1], reverse=True)
        ),
        "top_failed_users": dict(failed_by_user.most_common(10)),
        "accepted_ips": dict(accepted_by_ip.most_common(10)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="ssh_log_audit",
        description="Audit SSH/auth logs for brute-force IPs and repeated failures.",
    )
    parser.add_argument("logfile", nargs="?", help="Path to log file (reads stdin if omitted).")
    parser.add_argument(
        "-t", "--threshold", type=int, default=5, help="Failed attempts to flag an IP (default: 5)."
    )
    parser.add_argument("--json", action="store_true", help="Output results as JSON.")
    args = parser.parse_args()

    if args.logfile:
        try:
            with open(args.logfile, "r", encoding="utf-8", errors="replace") as f:
                report = audit_lines(f, threshold=args.threshold)
        except OSError as exc:
            print(f"Error reading file: {exc}", file=sys.stderr)
            return 1
    else:
        report = audit_lines(sys.stdin, threshold=args.threshold)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Failed logins:   {report['total_failed']}")
    print(f"Accepted logins: {report['total_accepted']}")
    print(f"Flagged IPs (>={report['threshold']} fails):")
    if not report["flagged_ips"]:
        print("  None")
    else:
        for ip, count in report["flagged_ips"].items():
            print(f"  {ip}: {count}")

    print("Top failed usernames:")
    if not report["top_failed_users"]:
        print("  None")
    else:
        for user, count in report["top_failed_users"].items():
            print(f"  {user}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
