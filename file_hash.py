#!/usr/bin/env python3
"""Zero-dependency file integrity hasher and checksum verifier."""

import argparse
import hashlib
import sys

CHUNK_SIZE = 65536


def hash_file(path: str, algo: str = "sha256") -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="file_hash",
        description="Compute and verify file hashes for integrity checks.",
    )
    parser.add_argument("file", help="Path to the file to hash.")
    parser.add_argument(
        "-a",
        "--algo",
        choices=["sha256", "sha512", "sha1", "md5"],
        default="sha256",
        help="Hash algorithm (default: sha256).",
    )
    parser.add_argument(
        "--expect",
        help="Expected hex digest to verify against.",
    )
    args = parser.parse_args()

    try:
        digest = hash_file(args.file, args.algo)
    except OSError as exc:
        print(f"Error reading file: {exc}", file=sys.stderr)
        return 1

    print(f"{args.algo.upper()}: {digest}")

    if args.expect:
        if digest.lower() == args.expect.strip().lower():
            print("MATCH: File integrity verified.")
            return 0
        print("MISMATCH: File hash does not match expected value.")
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
