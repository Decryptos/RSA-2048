# Bounded local regression controls

Run python -m unittest -v test_boundary_controls with the pinned runtime dependencies installed. These tests exercise the existing Fermat implementation using a known toy positive control and an ephemeral, normally generated 2048-bit RSA negative control. No user-provided modulus, external targets, external factorers or network operations are accepted by the tests.

The logs report actual elapsed time, bit length, method, step limit and outcome, not private values. A nontrivial divisor is not automatically a complete prime decomposition or private-key recovery. A miss is inconclusive and does not prove security. An unexpected divisor triggers independent review, not an assumption that the result is false. The two-second cooperative deadline is not an exact wall-clock guarantee; the CI job has a separate timeout.

These are fixed correctness controls, not a size-escalation benchmark or a claim about the maximum factor size of the engine. Timing depends on hardware and generated fixtures; do not compare raw timing output for reproducibility.

The fixed toy fixture must produce a complete prime pair; composite partial splits are rejected as complete decompositions. The regression suite tests an already expired cooperative deadline. CI additionally enforces a 30-second process timeout with a 5-second forced-stop grace period, including test startup and local key generation. The report schema is versioned and separates non-deterministic timing from stable metadata. This is not a universal execution-budget guarantee for the application.

The toy result classifier distinguishes complete prime pairs, partial splits (including composite divisors), trivial divisors, invalid output, prime inputs and inconclusive misses. It checks only small educational integers up to 65,535, rejects implicit coercion, and uses SymPy primality checks within that bounded range. A repeated prime pair is a complete mathematical decomposition, not evidence of a valid RSA key. This classifier is a regression-test helper, not wired into any operational factorisation or recovery routine.
