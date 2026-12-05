"""Offline PRNG assurance checks. No external keys or secret output."""
from __future__ import annotations

import ast
import hashlib
import json
import multiprocessing as mp
from pathlib import Path
import secrets


def source_policy(source: str) -> list[str]:
    """Conservative source-level leads, not proof of insecure key generation.

    Alias and instance tracking is syntactic, not full data-flow analysis.
    """
    tree = ast.parse(source)
    modules = {"random"}
    constructors = set()
    seed_functions = set()
    instances = set()
    findings = set()
    nodes = list(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "random":
                    modules.add(item.asname or item.name)
                    findings.add("noncryptographic_random_import")
        elif isinstance(node, ast.ImportFrom) and node.module == "random":
            for item in node.names:
                if item.name != "SystemRandom":
                    findings.add("noncryptographic_random_import")
                if item.name == "Random":
                    constructors.add(item.asname or item.name)
                if item.name == "seed":
                    seed_functions.add(item.asname or item.name)

    def is_constructor(call):
        if not isinstance(call, ast.Call):
            return False
        func = call.func
        return (isinstance(func, ast.Name) and func.id in constructors
                or isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in modules and func.attr == "Random")

    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and is_constructor(node.value):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            instances.update(target.id for target in targets if isinstance(target, ast.Name))
        if is_constructor(node):
            findings.add("noncryptographic_random_instance")
            if node.args or node.keywords:
                findings.add("explicit_noncryptographic_seed")

    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in seed_functions:
            findings.add("explicit_noncryptographic_seed")
        elif (isinstance(func, ast.Attribute) and func.attr == "seed"
              and isinstance(func.value, ast.Name)
              and func.value.id in modules | instances):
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
