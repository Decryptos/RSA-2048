# Bounded local regression controls

Run python -m unittest -v test_boundary_controls with the pinned runtime dependencies installed. These tests exercise the existing Fermat implementation using a known toy positive control and an ephemeral, normally generated 2048-bit RSA negative control. No user-provided modulus, external targets, external factorers or network operations are accepted by the tests.

The logs report actual elapsed time, bit length, method, step limit and outcome, not private values. A nontrivial divisor is not automatically a complete prime decomposition or private-key recovery. A miss is inconclusive and does not prove security. An unexpected divisor triggers independent review, not an assumption that the result is false. The two-second cooperative deadline is not an exact wall-clock guarantee; the CI job has a separate timeout.

These are fixed correctness controls, not a size-escalation benchmark or a claim about the maximum factor size of the engine. Timing depends on hardware and generated fixtures; do not compare raw timing output for reproducibility.
