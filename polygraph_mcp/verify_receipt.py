"""CLI helper to verify an Ed25519-signed CanaryEye audit receipt."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from polygraph_mcp.verdict import verify_receipt_signature


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="polygraph_mcp.verify_receipt",
        description="Verify an Ed25519-signed CanaryEye audit receipt JSON file.",
    )
    parser.add_argument("receipt_path", type=Path, help="Path to receipt JSON file")
    parser.add_argument(
        "--public-key-hex",
        default=None,
        help="Optional pinned Ed25519 public key hex (defaults to configured trust anchor)",
    )
    args = parser.parse_args(argv)

    receipt = json.loads(args.receipt_path.read_text(encoding="utf-8"))
    valid = verify_receipt_signature(receipt, expected_public_key_hex=args.public_key_hex)
    print(json.dumps({"valid": valid, "audit_id": receipt.get("audit_id")}))
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
