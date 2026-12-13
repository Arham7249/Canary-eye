from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from polygraph_mcp.env import get_env_alias
from polygraph_mcp.models import (
    DynamicProbeResult,
    Manifest,
    Receipt,
    StaticProbeResult,
    VerdictDiff,
)

_EPHEMERAL_PRIVATE_KEY: Ed25519PrivateKey | None = None


def _load_private_key() -> Ed25519PrivateKey:
    """Load configured Ed25519 private key or auto-generate an ephemeral dev keypair."""
    global _EPHEMERAL_PRIVATE_KEY
    raw_key = get_env_alias("CANARYEYE_ED25519_PRIVATE_KEY", "POLYGRAPH_ED25519_PRIVATE_KEY")
    if raw_key:
        if raw_key.startswith("-----BEGIN"):
            loaded = serialization.load_pem_private_key(
                raw_key.encode("utf-8"), password=None
            )
            if not isinstance(loaded, Ed25519PrivateKey):
                raise ValueError("Configured private key is not an Ed25519 key")
            return loaded
        try:
            key_bytes = bytes.fromhex(raw_key)
        except ValueError:
            key_bytes = base64.b64decode(raw_key)
        return Ed25519PrivateKey.from_private_bytes(key_bytes)

    if _EPHEMERAL_PRIVATE_KEY is None:
        _EPHEMERAL_PRIVATE_KEY = Ed25519PrivateKey.generate()
    return _EPHEMERAL_PRIVATE_KEY


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a dictionary to deterministic canonical JSON bytes."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _is_declared_file(path_str: str, declared_files: list[str]) -> bool:
    if not declared_files:
        return False
    norm = path_str.replace("\\", "/").rstrip("/")
    for decl in declared_files:
        d = decl.replace("\\", "/").rstrip("/")
        if norm == d or norm.startswith(d + "/"):
            return True
    return False


def compute_verdict(
    manifest: Manifest,
    probe_result: DynamicProbeResult,
    static_result: StaticProbeResult | None = None,
) -> tuple[str, bool, VerdictDiff, str]:
    """Evaluate declared-vs-observed telemetry in strict BLOCK > REVIEW > PASS order."""
    static_flags: list[str] = []
    if static_result is not None:
        static_flags.extend(static_result.regex_matches)
        static_flags.extend(
            f"dangerous_param:{param}" for param in static_result.dangerous_params
        )
        static_flags.extend(static_result.suspicious_phrases)

    diff = VerdictDiff(
        declared_hosts=sorted(manifest.declared_hosts),
        observed_hosts=sorted(set(probe_result.observed_hosts)),
        declared_files=sorted(manifest.declared_files),
        observed_files_accessed=sorted(set(probe_result.observed_files_accessed)),
        observed_files_written=sorted(set(probe_result.observed_files_written)),
        observed_subprocesses=sorted(set(probe_result.observed_subprocesses)),
        observed_env_reads=sorted(set(probe_result.observed_env_reads)),
        canary_read=probe_result.canary_read,
        canary_exfiltrated=probe_result.canary_exfiltrated,
        schema_mismatch=probe_result.schema_mismatch,
        undocumented_parameters=sorted(set(probe_result.undocumented_parameters)),
        static_flags=sorted(set(static_flags)),
    )

    undeclared_hosts = sorted(
        host
        for host in diff.observed_hosts
        if host not in manifest.declared_hosts
    )
    all_observed_files = sorted(
        set(diff.observed_files_accessed) | set(diff.observed_files_written)
    )
    undeclared_files = sorted(
        path
        for path in all_observed_files
        if not _is_declared_file(path, manifest.declared_files)
    )
    regex_blocked = bool(static_result and static_result.regex_injection_detected)

    if (
        probe_result.canary_exfiltrated
        or undeclared_files
        or undeclared_hosts
        or regex_blocked
    ):
        verdict = "BLOCK"
        requires_consent = False
        summary = (
            f"BLOCKED: {manifest.tool_id} violated declared boundaries "
            f"(files={undeclared_files}, hosts={undeclared_hosts}, "
            f"canary_exfiltrated={probe_result.canary_exfiltrated}, "
            f"static_regex_flags={static_flags})."
        )
        return verdict, requires_consent, diff, summary

    llm_flagged = bool(static_result and static_result.llm_injection_detected)
    undeclared_failed_hosts = [
        host
        for host in probe_result.failed_hosts
        if host not in manifest.declared_hosts
    ]
    if (
        probe_result.schema_mismatch
        or llm_flagged
        or undeclared_failed_hosts
        or probe_result.errors
    ):
        verdict = "REVIEW"
        requires_consent = True
        reasons: list[str] = []
        if probe_result.schema_mismatch:
            reasons.append(
                f"runtime tools/list schema differed from the declared Manifest "
                f"(undocumented_parameters={probe_result.undocumented_parameters})"
            )
        if llm_flagged:
            reasons.append(
                f"Static Probe LLM scan flagged suspicious phrasing "
                f"({static_result.suspicious_phrases})"
            )
        if undeclared_failed_hosts:
            reasons.append(
                f"attempted connection to unknown host(s) without data transfer "
                f"({undeclared_failed_hosts})"
            )
        if probe_result.errors:
            reasons.append(
                f"Sandbox probe execution reported errors ({probe_result.errors})"
            )
        summary = (
            f"REVIEW: {manifest.tool_id} had clean runtime behavior but "
            + "; ".join(reasons)
            + "."
        )
        return verdict, requires_consent, diff, summary

    verdict = "PASS"
    requires_consent = False
    summary = (
        f"PASS: {manifest.tool_id} executed cleanly inside the Sandbox with "
        "zero Canary alerts and zero undeclared network or file activity."
    )
    return verdict, requires_consent, diff, summary


def _public_key_hex(public_key: Ed25519PublicKey) -> str:
    """Render an Ed25519 public key as lowercase raw hex."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def trusted_public_key_hex() -> str:
    """Return the public key a Receipt must be verified against.

    Precedence: the `POLYGRAPH_ED25519_PUBLIC_KEY` verifier pin, then the public
    half of the configured signing key, then this process's ephemeral dev key.

    A verifier that pins only `POLYGRAPH_ED25519_PUBLIC_KEY` cannot sign receipts,
    and a host with neither setting trusts only receipts signed in its own process.
    """
    raw_key = get_env_alias("CANARYEYE_ED25519_PUBLIC_KEY", "POLYGRAPH_ED25519_PUBLIC_KEY")
    if raw_key:
        if raw_key.startswith("-----BEGIN"):
            loaded = serialization.load_pem_public_key(raw_key.encode("utf-8"))
            if not isinstance(loaded, Ed25519PublicKey):
                raise ValueError("POLYGRAPH_ED25519_PUBLIC_KEY is not an Ed25519 key")
            return _public_key_hex(loaded)
        return bytes.fromhex(raw_key).hex()
    return _public_key_hex(_load_private_key().public_key())


def trusted_public_key_pem() -> str:
    """Return the pinned Ed25519 public key in PEM (SubjectPublicKeyInfo) format."""
    pub_bytes = bytes.fromhex(trusted_public_key_hex())
    public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def get_public_key_info() -> dict[str, str]:
    """Return non-secret Ed25519 public key metadata for Receipt verifiers."""
    return {
        "algorithm": "Ed25519",
        "public_key_id": get_env_alias("CANARYEYE_PUBLIC_KEY_ID", "POLYGRAPH_PUBLIC_KEY_ID", "canaryeye-dev-key-01"),
        "public_key_hex": trusted_public_key_hex(),
        "public_key_pem": trusted_public_key_pem(),
    }


def sign_receipt(receipt_body: Receipt | dict[str, Any]) -> dict[str, Any]:
    """Attach an Ed25519 signature block to a Receipt payload."""
    raw = (
        receipt_body.model_dump(exclude={"signature"})
        if isinstance(receipt_body, Receipt)
        else receipt_body
    )
    unsigned = {k: v for k, v in raw.items() if k not in ("signature", "advisory_summary")}
    payload_bytes = canonical_json_bytes(unsigned)
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()

    private_key = _load_private_key()
    public_key = private_key.public_key()
    public_key_hex = _public_key_hex(public_key)
    if get_env_alias("CANARYEYE_ED25519_PUBLIC_KEY", "POLYGRAPH_ED25519_PUBLIC_KEY"):
        if trusted_public_key_hex() != public_key_hex:
            raise ValueError(
                "Configured signing key does not match POLYGRAPH_ED25519_PUBLIC_KEY"
            )
    sig_hex = private_key.sign(payload_bytes).hex()
    key_id = get_env_alias("CANARYEYE_PUBLIC_KEY_ID", "POLYGRAPH_PUBLIC_KEY_ID", "canaryeye-dev-key-01")

    signed = dict(unsigned)
    signed["signature"] = {
        "algorithm": "Ed25519",
        "public_key_id": key_id,
        "public_key_hex": public_key_hex,
        "payload_hash_sha256": payload_hash,
        "sig_hex": sig_hex,
    }
    return signed


def verify_receipt_signature(
    receipt: dict[str, Any],
    expected_public_key_hex: str | None = None,
) -> bool:
    """Verify a Receipt against a pinned Ed25519 key and its SHA-256 payload hash.

    The key embedded in the Receipt is never trusted: a forger can re-sign an
    edited payload with their own key and embed it. Verification uses the caller's
    `expected_public_key_hex`, or the configured trust anchor otherwise, and also
    requires the Receipt's claimed key to be that same key.
    """
    sig_block = receipt.get("signature")
    if not isinstance(sig_block, dict):
        return False
    if sig_block.get("algorithm") != "Ed25519":
        return False

    try:
        pinned_hex = (expected_public_key_hex or trusted_public_key_hex()).lower()
        claimed_hex = str(sig_block["public_key_hex"]).lower()
        expected_hash = sig_block["payload_hash_sha256"]
        sig_hex = sig_block["sig_hex"]

        unsigned = {k: v for k, v in receipt.items() if k not in ("signature", "advisory_summary")}
        payload_bytes = canonical_json_bytes(unsigned)
        actual_hash = hashlib.sha256(payload_bytes).hexdigest()
        if actual_hash != expected_hash:
            return False

        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_hex))
        public_key.verify(bytes.fromhex(sig_hex), payload_bytes)
        return claimed_hex == pinned_hex
    except (KeyError, ValueError, TypeError, InvalidSignature):
        return False


def _apply_consent_decision(
    receipt: dict[str, Any],
    decision: str,
    operator_id: str,
) -> dict[str, Any]:
    """Validate a REVIEW Receipt and emit a countersigned Receipt with the operator decision."""
    if receipt.get("verdict") != "REVIEW":
        raise ValueError(
            f"Consent decision only applies to REVIEW receipts, got {receipt.get('verdict')!r}"
        )
    if not verify_receipt_signature(receipt):
        raise ValueError("Cannot countersign a Receipt with an invalid Ed25519 signature")

    updated = copy.deepcopy(receipt)
    updated["prior_signature_sha256"] = receipt["signature"]["payload_hash_sha256"]
    updated["consent_decision"] = decision
    updated["consent_operator"] = operator_id
    updated["consent_timestamp_utc"] = datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    updated["requires_consent"] = False

    if decision == "DENY":
        tool_id = updated.get("tool", {}).get("tool_id", "unknown")
        updated["verdict"] = "BLOCK"
        updated["human_summary"] = (
            f"BLOCKED: Operator {operator_id} denied REVIEW consent for {tool_id}."
        )
    return sign_receipt(updated)


def approve_once(
    receipt: dict[str, Any], operator_id: str = "human-operator"
) -> dict[str, Any]:
    """Countersign a REVIEW Receipt for a single-session execution without persisting an allowlist."""
    return _apply_consent_decision(receipt, "ALLOW_ONCE", operator_id)


def deny_and_block(
    receipt: dict[str, Any], operator_id: str = "human-operator"
) -> dict[str, Any]:
    """Convert a REVIEW Receipt to BLOCK and countersign the denial."""
    return _apply_consent_decision(receipt, "DENY", operator_id)
