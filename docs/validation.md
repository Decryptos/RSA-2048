# Validation and evidence

| Component | What is checked | What is not established |
|---|---|---|
| Boundary controls | Known toy complete prime pair; local RSA-2048 bounded Fermat observation | General factorisation limit |
| PRNG assurance | Source-pattern review and fresh-process randomness observation | Entropy quality or exploitability |
| Evidence review | Declared controls, digest consistency, schema version | Provenance or independent verification |
| Optional dependency inventory | PATH presence and package metadata | Executable compatibility |
| Crypto input handling | Invalid key formats and sanitised loader errors | Trust-chain validation |
| RSA generation | All supported sizes, mathematical consistency and local round trip | Production security certification |

Reports from defensive_evidence.py carry schema_version 1. An inconclusive observation must remain inconclusive; never substitute a predicted result for an observed one. See BOUNDARY_CONTROLS.md, ASSESSMENT_GOVERNANCE.md and DEPENDENCY_INVENTORY.md for exact scope.

Run the full suite with python -m unittest discover -v. GitHub Actions executes the regression matrix on Python 3.10, 3.11 and 3.12. Compare stable metadata, not elapsed time, when reviewing reproducibility.
