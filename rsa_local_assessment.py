"""Assess locally supplied RSA public keys without writing private material."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import time

from decrypto_crypto import parse_rsa_public
from rsa_recovery import evidence_record, recover, roca_fingerprint

MAX_PEERS = 32
MAX_FILE_BYTES = 1024 * 1024


def load_public(path):
    with Path(path).expanduser().open("rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("Input exceeds the public key file size limit")
    key = parse_rsa_public(data)
    numbers = key.public_numbers()
    if numbers.n.bit_length() > 8192:
        raise ValueError("Modulus exceeds 8192-bit limit")
    return numbers


def fingerprint(n):
    return hashlib.sha256(str(n).encode("ascii")).hexdigest()


def assess(key_path, peer_paths=(), seconds=5):
    if len(peer_paths) > MAX_PEERS:
        raise ValueError("At most 32 peer keys may be supplied")
    if not math.isfinite(seconds) or not 0 < seconds <= 60:
        raise ValueError("Budget must be between 0 and 60 seconds")
    public = load_public(key_path)
    peers = [load_public(path) for path in peer_paths]
    matches = []
    comparable_peer = None
    for peer in peers:
        if peer.n == public.n:
            status = "duplicate modulus; no distinct-factor conclusion"
        else:
            divisor = math.gcd(public.n, peer.n)
            if 1 < divisor < public.n and peer.n % divisor == 0:
                status = "nontrivial common divisor; requires factor validation"
                if comparable_peer is None:
                    comparable_peer = peer.n
            else:
                status = "no nontrivial common divisor found"
        matches.append({"modulus_sha256_decimal": fingerprint(peer.n), "status": status})

    start = time.monotonic()
    result = recover(public.n, public.e, seconds=seconds, peer_n=comparable_peer)
    record = evidence_record(public.n, public.e, seconds, result,
                             time.monotonic() - start, comparable_peer)
    return {
        "schema_version": 1,
        "input_bits": public.n.bit_length(),
        "public_exponent": public.e,
        "modulus_sha256_decimal": fingerprint(public.n),
        "peer_comparisons": matches,
        "roca_screen": "match; independent confirmation required" if roca_fingerprint(public.n)
                       else "no fingerprint match; not proof of security",
        "recovery": record,
        "not_assessed": ["key generation entropy", "private key leakage", "side channels",
                         "hardware faults", "remote padding oracles"],
        "limits": "Local input only; a missed weakness is inconclusive. "
                  "Budget applies to recovery, not file parsing or peer comparisons.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key", help="RSA public key or certificate in PEM/DER")
    parser.add_argument("--peer", action="append", default=[], help="Peer public key/certificate; repeat up to 32 times")
    parser.add_argument("--seconds", type=float, default=5)
    args = parser.parse_args()
    try:
        print(json.dumps(assess(args.key, args.peer, args.seconds), indent=2))
    except (ValueError, OSError) as exc:
        parser.exit(2, f"Assessment failed: {exc}\n")


if __name__ == "__main__":
    main()
