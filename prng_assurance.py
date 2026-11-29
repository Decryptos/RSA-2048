"""Offline PRNG assurance checks. No external keys or secret output."""
from __future__ import annotations

import ast
import hashlib
import json
import multiprocessing as mp
from pathlib import Path
import secrets


def source_policy(source: str) -> list[str]:
    """Conservative source-level leads, not proof of insecure key generation."""
    tree = ast.parse(source)
    modules = {"random"}
    findings = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "random":
                    modules.add(item.asname or item.name)
                    findings.add("noncryptographic_random_import")
        elif isinstance(node, ast.ImportFrom) and node.module == "random":
            if any(item.name not in {"SystemRandom"} for item in node.names):
                findings.add("noncryptographic_random_import")
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in modules and node.func.attr == "seed"):
            findings.add("explicit_noncryptographic_seed")
    return sorted(findings)


def _sample_digest() -> bytes:
    return hashlib.sha256(secrets.token_bytes(32)).digest()


def _child(send) -> None:
    try:
        send.send_bytes(_sample_digest())
    finally:
        send.close()


def fresh_process_check() -> dict:
    """Compare two fresh OS-backed draws without exposing the draws."""
    method = "fork" if "fork" in mp.get_all_start_methods() else "spawn"
    ctx = mp.get_context(method)
    receive, send = ctx.Pipe(duplex=False)
    process = ctx.Process(target=_child, args=(send,))
    parent = _sample_digest()
    process.start()
    send.close()
    try:
        if not receive.poll(10):
            return {"status": "inconclusive", "process_method": method}
        try:
            child = receive.recv_bytes(maxlength=32)
        except (EOFError, OSError):
            return {"status": "inconclusive", "process_method": method}
        process.join(2)
        if process.exitcode != 0 or len(child) != 32:
            return {"status": "inconclusive", "process_method": method}
        return {"status": "pass" if child != parent else "fail",
                "process_method": method}
    finally:
        receive.close()
        if process.is_alive():
            process.terminate()
        process.join()


def run() -> dict:
    source_path = Path(__file__).resolve().with_name("rsa_keygen_lab.py")
    try:
        findings = source_policy(source_path.read_text(encoding="utf-8"))
        source = {"status": "review" if findings else "no_pattern_observed",
                  "findings": findings}
    except (OSError, SyntaxError, UnicodeError):
        source = {"status": "inconclusive", "findings": []}
    return {
        "source_policy": source,
        "fresh_process": fresh_process_check(),
        "roca": {"status": "not_tested", "note": "Record vendor detector results separately."},
        "dad_d": dict.fromkeys(("disclosure", "alteration", "disruption", "destruction"), "not_tested"),
        "limitations": [
            "A source pattern does not establish a vulnerable key.",
            "Two distinct draws do not prove entropy quality or independence.",
            "No external keys, network requests, factor recovery or private material output.",
            "No DAD/D impact or general cryptographic security claim."
        ]
    }


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["fresh_process"]["status"] == "pass"
                     and report["source_policy"]["status"] == "no_pattern_observed" else 2)
