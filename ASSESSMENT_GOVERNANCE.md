# Offline evidence-review governance

Run the independent evidence-review CLI with mandatory authorization, target, record and output arguments. Copy the blank AUTHORIZATION.template.json into a private engagement directory and populate it using the actual written scope. Scope entries must be absolute local file paths with a file: prefix. No network support.

The CLI reviews existing defensive-control artifacts only; it does not invoke crypto recovery or assessment engines. The record JSON contains id, category, observation, positive_control, negative_control, evidence_sha256 and elapsed_s. Reports remain unverified until independently reviewed; digest matching alone does not verify provenance or a security finding. Digest mismatches are rejected rather than written as findings.

The authorization record is an operator declaration, not a verified signature, contract or proof of permission. The audit log is append-mode but not immutable, and local callers with filesystem privileges can bypass this workflow. Use an operator-owned private directory outside the repository on a trusted Linux filesystem. Do not store secrets or real engagement records in Git. File scope checks assume trusted local directories without concurrent hostile modification. Existing educational entry points are unchanged and are not governed by this CLI. No new offensive capability.

For security issues, use the repository's private vulnerability reporting feature if enabled; otherwise contact the maintainer privately without posting secrets.
