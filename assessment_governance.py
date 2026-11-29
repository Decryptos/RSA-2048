"""Offline evidence-review governance, not a cryptanalytic execution gateway."""
import argparse
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

from defensive_evidence import ControlRecord, review_artifact

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
LIMIT = 8 * 1024 * 1024


def read_bytes(path, limit):
    with Path(path).open("rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Regular file required")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Input exceeds size limit")
    return data


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def read_json(path):
    value = json.loads(read_bytes(path, 65536), object_pairs_hook=unique_fields)
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


def timestamp(value):
    t = datetime.fromisoformat(value)
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError("Timezone required")
    return t


def authorize(auth, target, now=None):
    for field in ("engagement_id", "operator", "client", "written_auth_ref"):
        value = auth.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            raise ValueError("Missing or invalid authorization field")
    if not ID.fullmatch(auth["engagement_id"]):
        raise ValueError("Invalid engagement ID")
    start, end = timestamp(auth["valid_from"]), timestamp(auth["valid_until"])
    now = datetime.now(timezone.utc) if now is None else now
    if not start <= now <= end or start >= end:
        raise ValueError("Authorization outside validity period")
    scopes = auth.get("scope")
    if not isinstance(scopes, list) or not 1 <= len(scopes) <= 32:
        raise ValueError("Local scope required")
    path = Path(target).resolve(strict=True)
    if not path.is_file():
        raise ValueError("Regular evidence file required")
    roots = []
    for entry in scopes:
        if not isinstance(entry, str) or not entry.startswith("file:"):
            raise ValueError("Only local file scope supported")
        raw = Path(entry[5:])
        if not raw.is_absolute() or ".." in raw.parts:
            raise ValueError("Scope must be an absolute canonical local path")
        root = raw.resolve(strict=True)
        if root == Path(root.anchor):
            raise ValueError("Filesystem-wide scope is not permitted")
        roots.append(root)
    if not any(path == root or (root.is_dir() and root in path.parents) for root in roots):
        raise ValueError("Evidence outside recorded scope")
    return path


def audit(directory, event, engagement=None):
    # The caller must own this private directory. Do not log paths or raw evidence.
    path = Path(directory) / "audit.jsonl"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("Audit file must be private and regular")
        stream.write(json.dumps({"event": event, "engagement_id": engagement,
                                 "timestamp": datetime.now(timezone.utc).isoformat()}) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def private_directory(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Output directory cannot be a symlink")
    path.mkdir(mode=0o700, parents=False, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise ValueError("Output directory must be private and operator-owned")
    return path


def assess(auth_path, target, record_path, output_dir):
    output = private_directory(output_dir)
    audit(output, "attempt")
    engagement = None
    try:
        auth = read_json(auth_path)
        path = authorize(auth, target)
        engagement = auth["engagement_id"]
        audit(output, "scope_record_accepted", engagement)
        raw = read_json(record_path)
        if set(raw) != {"id", "category", "observation", "positive_control",
                        "negative_control", "evidence_sha256", "elapsed_s"}:
            raise ValueError("Unexpected evidence record fields")
        finding_id = raw.pop("id")
        if not isinstance(finding_id, str) or not ID.fullmatch(finding_id):
            raise ValueError("Invalid finding ID")
        result = review_artifact(ControlRecord(**raw), read_bytes(path, LIMIT))
        # No client-ready verified claim from operator-supplied metadata alone.
        result["verification"] = "unverified"
        result["engagement_id"] = engagement
        if not result["digest_matches"]:
            raise ValueError("Evidence digest mismatch")
        audit(output, "review_completed", engagement)
        destination = output / (finding_id + ".json")
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
        audit(output, "review_saved", engagement)
        return destination
    except (OSError, ValueError, TypeError, KeyError):
        audit(output, "review_rejected", engagement)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("authorization", "target", "record", "output"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        assess(args.authorization, args.target, args.record, args.output)
    except (OSError, ValueError, TypeError, KeyError):
        parser.exit(2, "Evidence review refused or failed; inspect local audit record.\n")
    print("Local evidence review saved; independent verification required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
