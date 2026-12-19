#!/usr/bin/env python3
"""IPv4/IPv6 CIDR subnet inspector and authorized-scope overlap checker."""

import argparse
import ipaddress
import sys


def inspect_network(cidr: str) -> dict:
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = list(net.hosts())
    return {
        "cidr": str(net),
        "version": net.version,
        "netmask": str(net.netmask),
        "network_address": str(net.network_address),
        "broadcast_address": str(net.broadcast_address) if net.version == 4 else "N/A",
        "num_addresses": net.num_addresses,
        "usable_hosts": len(hosts),
        "first_host": str(hosts[0]) if hosts else "N/A",
        "last_host": str(hosts[-1]) if hosts else "N/A",
        "is_private": net.is_private,
    }


def check_target(target: str, scope_cidrs: list[str]) -> tuple[bool, str | None]:
    addr = ipaddress.ip_address(target)
    for cidr in scope_cidrs:
        net = ipaddress.ip_network(cidr, strict=False)
        if net.version == addr.version and addr in net:
            return True, str(net)
    return False, None


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="cidr_scope",
        description="Inspect CIDR blocks and check if target IPs fall inside authorized scope.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    info = sub.add_parser("info", help="Show subnet details for a CIDR block.")
    info.add_argument("cidr", help="Example: 192.168.1.0/24")

    check = sub.add_parser("check", help="Check whether an IP is inside allowed CIDR ranges.")
    check.add_argument("ip", help="Target IP address to verify.")
    check.add_argument("scope", nargs="+", help="One or more allowed CIDR blocks.")

    args = parser.parse_args()

    try:
        if args.command == "info":
            data = inspect_network(args.cidr)
            for k, v in data.items():
                print(f"{k:18s}: {v}")
            return 0

        if args.command == "check":
            in_scope, matched = check_target(args.ip, args.scope)
            if in_scope:
                print(f"IN SCOPE: {args.ip} matches {matched}")
                return 0
            print(f"OUT OF SCOPE: {args.ip} does not match any provided CIDR.")
            return 2
    except ValueError as exc:
        print(f"Invalid IP/CIDR input: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
