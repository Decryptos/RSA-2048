# Security policy

This repository is an offline educational cryptography workbench. Use disposable local fixtures and explicitly authorised inputs. It is not a general RSA-2048 breaker. A bounded search miss is inconclusive, not a security proof.

Do not include private keys, decrypted data, real engagement records, or credentials in issues, reports, commits or CI output. If GitHub private vulnerability reporting is enabled, use that facility to report security defects. Otherwise contact the maintainer privately before disclosing details. Do not open a public issue containing sensitive material.

The evidence-review CLI requires an operator-declared written authorisation reference and local file scope. It does not authenticate signatures, provide an immutable audit trail, or govern legacy entry points. See ASSESSMENT_GOVERNANCE.md. Keep the health endpoint private; see CLOUD_RUNTIME.md.
