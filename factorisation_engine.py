"""Bounded arbitrary-precision factorisation for controlled laboratory experiments.



Accepts integers up to 2056 bits by default. Uses small-prime elimination,

Miller-Rabin, Fermat, Pollard p-1 (stage one), basic affine ECM (stage one),

and Pollard-Brent. Supporting a large input does NOT imply practical

factorisation of balanced RSA-sized semiprimes.



For factors greater than 64 bits, primality is *probable*, not formally proved.

A seeded run is reproducible but is NOT suitable for cryptographic key generation.

"""



import argparse

import math

import json

import random

import os

import platform

import pathlib

import shutil

import tempfile

import subprocess

import statistics

import sys

import time



SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)

MR64_BASES = (2, 325, 9375, 28178, 450775, 9780504, 1795265022)





class FactorisationTimeout(TimeoutError):

    """The allocated monotonic time budget has been exhausted."""





def check_deadline(deadline):

    if time.monotonic() >= deadline:

        raise FactorisationTimeout("Factorisation time budget exhausted")





def is_probable_prime(n, rounds=24, *, deadline=None, rng=None):

    """Deterministic below 2**64; probabilistic above that threshold."""

    if n < 2:

        return False

    for p in SMALL_PRIMES:

        if n % p == 0:

            return n == p



    d = n - 1

    s = 0

    while d % 2 == 0:

        s += 1

        d //= 2



    if n < 2**64:

        bases = MR64_BASES

    else:

        if rounds < 1:

            raise ValueError("At least one random Miller-Rabin round is required")

        if rng is None:

            rng = random.SystemRandom()

        bases = SMALL_PRIMES + tuple(rng.randrange(2, n - 1) for _ in range(rounds))



    for a in bases:

        if deadline is not None:

            check_deadline(deadline)

        a %= n

        if a < 2:

            continue

        x = pow(a, d, n)

        if x in (1, n - 1):

            continue

        for _ in range(s - 1):

            if deadline is not None:

                check_deadline(deadline)

            x = x * x % n

            if x == n - 1:

                break

        else:

            return False

    return True





def pollard_brent(n, deadline, rng):

    """Find a nontrivial divisor or raise FactorisationTimeout."""

    if n % 2 == 0:

        return 2

    if n % 3 == 0:

        return 3



    while True:

        check_deadline(deadline)

        y = rng.randrange(1, n)

        c = rng.randrange(1, n)

        m = 128

        g = r = 1

        ys = x = y



        while g == 1:

            check_deadline(deadline)

            x = y

            for i in range(r):

                # Check every 1024 iterations, not in a 1024-iteration block.

                if (i & 1023) == 0:

                    check_deadline(deadline)

                y = (y * y + c) % n



            k = 0

            while k < r and g == 1:

                ys = y

                q = 1

                for _ in range(min(m, r - k)):

                    y = (y * y + c) % n

                    q = q * abs(x - y) % n

                g = math.gcd(q, n)

                k += m

                check_deadline(deadline)

            r *= 2



        if g == n:

            g = 1

            while g == 1:

                check_deadline(deadline)

                ys = (ys * ys + c) % n

                g = math.gcd(abs(x - ys), n)

            # If this yields n, try a fresh random polynomial.

        if 1 < g < n:

            return g





def _primes_to(bound, deadline=None):

    if bound < 2:

        return []

    if deadline is not None:

        check_deadline(deadline)

    sieve = bytearray(b"\x01") * (bound + 1)

    sieve[:2] = b"\x00\x00"

    for i in range(2, math.isqrt(bound) + 1):

        if deadline is not None and (i & 127) == 0:

            check_deadline(deadline)

        if sieve[i]:

            sieve[i * i:bound + 1:i] = b"\x00" * (((bound - i * i) // i) + 1)

    if deadline is not None:

        check_deadline(deadline)

    return [i for i in range(2, bound + 1) if sieve[i]]





def pollard_pm1(n, bound, deadline):

    """Pollard p-1 stage one: effective when some factor's p-1 is smooth."""

    if bound < 2:

        return None

    a = 2

    for p in _primes_to(bound, deadline):

        check_deadline(deadline)

        power = p

        while power * p <= bound:

            power *= p

        a = pow(a, power, n)

    g = math.gcd(a - 1, n)

    return g if 1 < g < n else None





def fermat_factor(n, max_steps, deadline):

    """Find close factors of an odd integer within a bounded search."""

    if n % 2 == 0:

        return 2

    a = math.isqrt(n)

    if a * a < n:

        a += 1

    for i in range(max_steps):

        if (i & 1023) == 0:

            check_deadline(deadline)

        b2 = a * a - n

        b = math.isqrt(b2)

        if b * b == b2:

            d = a - b

            if 1 < d < n:

                return d

        a += 1

    return None





def _ec_add(P, Q, a, n):

    """Add affine curve points mod n; noninvertible slopes can expose factors.



    None represents the point at infinity (the group identity). This is a

    teaching implementation, not a constant-time or production ECM engine.

    """

    if P is None:

        return Q, None

    if Q is None:

        return P, None



    x1, y1 = P

    x2, y2 = Q

    if x1 == x2:

        if (y1 + y2) % n == 0:

            return None, None

        if P != Q:

            # Equal x mod n but mismatched y can differ across prime fields.

            for candidate in (y1 + y2, y1 - y2):

                g = math.gcd(candidate, n)

                if 1 < g < n:

                    return None, g

            return None, None

        den = (2 * y1) % n

        num = (3 * x1 * x1 + a) % n

    else:

        den = (x2 - x1) % n

        num = (y2 - y1) % n



    g = math.gcd(den, n)

    if 1 < g < n:

        return None, g

    if g == n:

        return None, None

    slope = (num * pow(den, -1, n)) % n

    x3 = (slope * slope - x1 - x2) % n

    return (x3, (slope * (x1 - x3) - y1) % n), None





def _ec_mul(k, P, a, n, deadline):

    """Double-and-add; infinity can occur during an intermediate operation."""

    result = None

    while k:

        check_deadline(deadline)

        if k & 1:

            result, divisor = _ec_add(result, P, a, n)

            if divisor is not None:

                return None, divisor

            # Do NOT stop when result is infinity: a later addition may undo it.

        k >>= 1

        if k:

            P, divisor = _ec_add(P, P, a, n)

            if divisor is not None:

                return None, divisor

            # Do NOT stop when P is infinity: it is a valid group identity.

    return result, None





def ecm_stage1(n, bound, curves, deadline, rng):

    """Basic ECM stage one; not a replacement for optimized GMP-ECM."""

    if bound < 2 or curves < 1:

        return None

    prime_powers = []

    for p in _primes_to(bound, deadline):

        power = p

        while power * p <= bound:

            power *= p

        prime_powers.append(power)



    for _ in range(curves):

        check_deadline(deadline)

        x, y, a = (rng.randrange(1, n) for _ in range(3))

        b = (y * y - x * x * x - a * x) % n

        discriminant = (4 * pow(a, 3, n) + 27 * pow(b, 2, n)) % n

        g = math.gcd(discriminant, n)

        if 1 < g < n:

            return g

        if g != 1:

            continue

        P = (x, y)

        for power in prime_powers:

            P, divisor = _ec_mul(power, P, a, n, deadline)

            if divisor is not None:

                return divisor

            if P is None:

                # Entire multiple is infinity; remaining multiples will be too.

                break

    return None





def siqs_divisor(n, deadline, seed=7):
    """Bounded experimental SIQS for small composites; requires SymPy.

    A worker process enforces the remaining shared time budget. The 128-bit
    cap is a research limit, not a claim that SIQS can solve RSA-2048.
    """
    if n.bit_length() > 128:
        return None
    check_deadline(deadline)
    code = ("import sys; from sympy.ntheory.qs import qs; "
            "n=int(sys.argv[1]); seed=int(sys.argv[2]); "
            "print(','.join(str(x) for x in qs(n,3000,10000,seed=seed)))")
    try:
        proc = subprocess.run([sys.executable, '-c', code, str(n), str(seed)],
                              capture_output=True, text=True,
                              timeout=max(0.001, deadline-time.monotonic()))
    except subprocess.TimeoutExpired:
        raise FactorisationTimeout('Factorisation time budget exhausted')
    check_deadline(deadline)
    if proc.returncode:
        raise RuntimeError('SIQS failed; install sympy to use --siqs')
    try:
        for item in proc.stdout.strip().split(','):
            d = int(item)
            if 1 < d < n and n % d == 0:
                return d
    except ValueError as exc:
        raise RuntimeError('SIQS returned invalid output') from exc
    return None


def _find_divisor(n, deadline, rng, fermat_steps, pm1_bound, ecm_bound,
                  ecm_curves, seed, siqs):
    """Share the remaining cooperative budget among enabled methods."""
    methods = []
    if fermat_steps:
        methods.append(lambda end: fermat_factor(n, fermat_steps, end))
    if pm1_bound >= 2:
        methods.append(lambda end: pollard_pm1(n, pm1_bound, end))
    if ecm_bound >= 2 and ecm_curves:
        methods.append(lambda end: ecm_stage1(n, ecm_bound, ecm_curves, end, rng))
    if siqs and n.bit_length() <= 128:
        methods.append(lambda end: siqs_divisor(n, end, seed if seed is not None else 7))
    methods.append(lambda end: pollard_brent(n, end, rng))
    for index, method in enumerate(methods):
        check_deadline(deadline)
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            raise FactorisationTimeout("Factorisation time budget exhausted")
        stage_deadline = deadline if index == len(methods) - 1 else now + remaining / (len(methods) - index)
        try:
            divisor = method(stage_deadline)
        except FactorisationTimeout:
            check_deadline(deadline)
            continue
        check_deadline(deadline)
        if divisor is not None:
            if not 1 < divisor < n or n % divisor:
                raise RuntimeError("Factorisation algorithm returned an invalid divisor")
            return divisor
    raise FactorisationTimeout("Factorisation time budget exhausted")


def factor(n, seconds=10.0, max_bits=2056, pm1_bound=10000,

           fermat_steps=10000, ecm_bound=200, ecm_curves=5, seed=None, siqs=False):

    """Return sorted probable-prime factors or raise on timeout.



    For components >64 bits, results use Miller-Rabin probable primality.

    A deterministic 'seed' enables replay of lab experiments, NOT key generation.

    """

    if isinstance(n, bool) or not isinstance(n, int):
        raise ValueError("Input must be a decimal integer")

    if n == 0:

        raise ValueError("Zero has no finite prime factorisation")

    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise ValueError("Time budget must be a finite number")

    if not math.isfinite(seconds) or seconds <= 0:

        raise ValueError("Time budget must be finite and positive")

    if not isinstance(max_bits, int) or max_bits < 1:

        raise ValueError("Maximum bit length must be a positive integer")

    if abs(n).bit_length() > max_bits:

        raise ValueError(f"Input exceeds {max_bits}-bit configured limit")

    if not 0 <= pm1_bound <= 1000000:

        raise ValueError("p-1 bound must be between 0 and 1000000")

    if (not 0 <= fermat_steps <= 10000000 or not 0 <= ecm_bound <= 100000

            or not 0 <= ecm_curves <= 1000):

        raise ValueError("Invalid Fermat/ECM configuration")



    deadline = time.monotonic() + seconds

    rng = random.SystemRandom() if seed is None else random.Random(seed)

    original = n

    result = []

    if n < 0:

        result.append(-1)

        n = -n



    pending = [n]

    while pending:

        check_deadline(deadline)

        value = pending.pop()

        if value == 1:

            continue

        for p in SMALL_PRIMES:

            while value % p == 0:

                check_deadline(deadline)

                result.append(p)

                value //= p

        if value == 1:

            continue

        if is_probable_prime(value, deadline=deadline, rng=rng):

            result.append(value)

            continue



        divisor = _find_divisor(value, deadline, rng, fermat_steps, pm1_bound,
                                ecm_bound, ecm_curves, seed, siqs)

        if not 1 < divisor < value or value % divisor:

            raise RuntimeError("Factorisation algorithm returned an invalid divisor")

        pending.extend((divisor, value // divisor))



    result.sort()

    if math.prod(result) != original:

        raise RuntimeError("Factorisation failed its product invariant")

    return result





def broadcast_lab_demo():
    """Fixed, deliberately insecure textbook RSA example; no external input."""
    moduli = (101 * 113, 107 * 131, 137 * 149)
    message = 42
    ciphertexts = [pow(message, 3, n) for n in moduli]
    product = math.prod(moduli)
    combined = sum(c * (product // n) * pow(product // n, -1, n)
                   for c, n in zip(ciphertexts, moduli)) % product
    low, high = 0, 1
    while high ** 3 < combined:
        high *= 2
    while low + 1 < high:
        mid = (low + high) // 2
        if mid ** 3 < combined:
            low = mid
        else:
            high = mid
    success = high ** 3 == combined and high == message
    print("Broadcast lab: raw RSA, e=3, same message to three recipients")
    print("Recovered lab plaintext matches:", success)
    print("This demonstrates an unpadded-message flaw, not key recovery.")
    return success


def wiener_lab_demo():
    """Fixed deliberately weak RSA example, not a general RSA attack.

    Educational reference: Prof. Bill Buchanan, CTF Generator: Low private
    exponent (d) in RSA — the Wiener attack.
    https://medium.com/asecuritysite-when-bob-met-alice/ctf-generator-low-private-exponent-d-in-rsa-the-wiener-attack-6270493de210
    """
    p, q, d = 1009, 1013, 5
    n = p * q
    e = pow(d, -1, (p - 1) * (q - 1))
    numerator, denominator = e, n
    h0, h1, k0, k1 = 0, 1, 1, 0
    recovered = None
    while denominator:
        a, remainder = divmod(numerator, denominator)
        numerator, denominator = denominator, remainder
        h0, h1 = h1, a * h1 + h0
        k0, k1 = k1, a * k1 + k0
        k, candidate = h1, k1
        if not k or (e * candidate - 1) % k:
            continue
        phi = (e * candidate - 1) // k
        total = n - phi + 1
        discriminant = total * total - 4 * n
        if discriminant < 0:
            continue
        root = math.isqrt(discriminant)
        if root * root == discriminant and (total + root) % 2 == 0:
            x, y = (total + root) // 2, (total - root) // 2
            if x > 1 and y > 1 and x * y == n:
                recovered = candidate
                break
    valid = recovered == d
    print("Wiener lab: deliberately small private exponent; verified:", valid)
    print("This weakness is not evidence against properly generated RSA.")
    return valid


def defensive_lab_demo():
    """Offline illustrations; not a test of a deployed service or timing."""
    def leaky_response(case):
        return {'bad_header': 'invalid header', 'bad_length': 'invalid length'}[case]
    def uniform_response(case):
        return 'invalid input'
    cases = ('bad_header', 'bad_length')
    leaky = len({leaky_response(case) for case in cases}) > 1
    uniform = len({uniform_response(case) for case in cases}) == 1
    # Textbook RSA arithmetic, tiny fixed key, deliberately not production signing.
    n, e, d, message = 3233, 17, 2753, 42
    signature = pow(message, d, n)
    original_valid = pow(signature, e, n) == message
    modified_signature = (signature + 1) % n
    altered_rejected = pow(modified_signature, e, n) != message
    print('Simulated distinct padding errors detected:', leaky)
    print('Simulated uniform padding errors:', uniform)
    print('Toy RSA signature verified:', original_valid)
    print('Altered toy signature rejected:', altered_rejected)
    print('Simulation only: no timing analysis or assessment of deployed services.')
    return leaky and uniform and original_valid and altered_rejected


def timing_lab_demo():
    """Interleaved timings of intentionally different toy workloads only.

    Python scheduling, hardware and runtime noise affect measurements. This
    is not a statistical side-channel assessment or constant-time proof.
    """
    samples = {"short": [], "long": []}
    rng = random.Random(42)
    order = ["short", "long"] * 200
    rng.shuffle(order)
    for label in order:
        start = time.perf_counter_ns()
        total = 0
        for j in range(100 if label == "short" else 1000):
            total += j
        samples[label].append(time.perf_counter_ns() - start)
    print("Toy workload medians in nanoseconds:")
    for label in ("short", "long"):
        print(f"  {label}: {statistics.median(samples[label]):.0f} (n={len(samples[label])})")
    print("Illustration only: no service, real padding, statistical proof, or constant-time guarantee.")


def key_generation_lab():
    """Offline fixed-size key-generation illustrations; no external keys."""
    def prime(rng):
        while True:
            candidate = rng.getrandbits(32) | (1 << 31) | 1
            if is_probable_prime(candidate):
                return candidate
    start = time.monotonic()
    rng = random.Random(23)
    shared, q1, q2 = prime(rng), prime(rng), prime(rng)
    while q2 == q1 or q1 == shared or q2 == shared:
        q1, q2 = prime(rng), prime(rng)
    n1, n2 = shared * q1, shared * q2
    common = math.gcd(n1, n2)
    shared_ok = 1 < common < min(n1, n2) and n1 % common == n2 % common == 0
    weak1, weak2 = prime(random.Random(91)), prime(random.Random(91))
    secure = random.SystemRandom()
    secure1, secure2 = prime(secure), prime(secure)
    print(json.dumps({
        "shared_prime": {"method": "gcd", "input_bits": [n1.bit_length(), n2.bit_length()],
                         "outcome": "shared_factor_verified" if shared_ok else "failed", "factor_verified": shared_ok},
        "randomness": {"method": "controlled_generator_comparison", "prime_bits": 32,
                       "seeded_generators_repeat": weak1 == weak2,
                       "system_random_samples_differ": secure1 != secure2,
                       "note": "Two different samples do not prove a generator secure."},
        "elapsed_seconds": round(time.monotonic() - start, 6),
        "time_limit_seconds": None,
        "scope": "synthetic offline teaching examples; no real key assessment"
    }, sort_keys=True))
    return shared_ok and weak1 == weak2


def rng_comparison_lab():
    """Local repeatability comparison, not a cryptographic randomness test."""
    seed = 42
    def py_sequence():
        rng = random.Random(seed)
        return [rng.getrandbits(32) for _ in range(4)]
    results = {"python_random": {"implementation": platform.python_implementation(),
                                  "version": platform.python_version(),
                                  "same_seed_repeats": py_sequence() == py_sequence()},
               "os_urandom": {"two_samples_differ": os.urandom(16) != os.urandom(16),
                              "note": "Different samples do not establish security."}}
    examples = {
        "c_rand": ("cc", ".c", r"""#include <stdio.h>
#include <stdlib.h>
int main(void) { srand(42); for(int i=0;i<4;i++) printf("%d ", rand()); return 0; }
"""),
        "cpp_mt19937": ("c++", ".cpp", r"""#include <iostream>
#include <random>
int main() { std::mt19937 g(42); for(int i=0;i<4;i++) std::cout << g() << ' '; }
""")}
    with tempfile.TemporaryDirectory(prefix="rng_lab_") as tmp:
        for name, (compiler, suffix, source) in examples.items():
            executable = shutil.which(compiler)
            if not executable:
                results[name] = {"status": "skipped: compiler unavailable"}
                continue
            source_path = pathlib.Path(tmp) / ("demo" + suffix)
            binary = pathlib.Path(tmp) / ("demo_" + name)
            source_path.write_text(source, encoding="utf-8")
            try:
                version = subprocess.run([executable, "--version"], check=True, capture_output=True, text=True, timeout=5).stdout.splitlines()[0]
                subprocess.run([executable, str(source_path), "-o", str(binary)], check=True, capture_output=True, text=True, timeout=20)
                first = subprocess.run([str(binary)], check=True, capture_output=True, text=True, timeout=5).stdout
                second = subprocess.run([str(binary)], check=True, capture_output=True, text=True, timeout=5).stdout
                results[name] = {"status": "ok", "compiler": version,
                                 "same_seed_repeats": first == second,
                                 "note": "C rand varies by runtime; MT19937 is not cryptographically secure."}
            except (subprocess.SubprocessError, OSError, IndexError) as exc:
                results[name] = {"status": "error", "error_type": type(exc).__name__}
    print(json.dumps({"seed": seed, "results": results,
                      "scope": "offline demonstration; repeatability is not a security test"}, sort_keys=True))
    return results["python_random"]["same_seed_repeats"] and all(
        item.get("status") != "error" and item.get("same_seed_repeats", True) for item in results.values())


def main():

    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument("number", nargs="?", type=int, help="Integer to factor (decimal)")

    parser.add_argument("--rng-comparison-lab", action="store_true", help="Compare local PRNG repeatability offline")

    parser.add_argument("--key-generation-lab", action="store_true", help="Run offline shared-prime and randomness examples")

    parser.add_argument("--timing-lab", action="store_true", help="Run offline toy timing demonstration")

    parser.add_argument("--defensive-lab", action="store_true", help="Run fixed offline padding and signature checks")

    parser.add_argument("--wiener-lab", action="store_true", help="Run fixed small-private-exponent demonstration")

    parser.add_argument("--broadcast-lab", action="store_true", help="Run fixed textbook RSA broadcast demonstration")

    parser.add_argument("--seconds", type=float, default=10.0,

                        help="Time limit (default: 10)")

    parser.add_argument("--max-bits", type=int, default=2056,

                        help="Maximum input bit length (default: 2056)")

    parser.add_argument("--pm1-bound", type=int, default=10000,

                        help="Pollard p-1 stage-one bound (0 disables)")

    parser.add_argument("--fermat-steps", type=int, default=10000)

    parser.add_argument("--ecm-bound", type=int, default=200)

    parser.add_argument("--ecm-curves", type=int, default=5)

    parser.add_argument("--seed", type=int, default=None,

                        help="Optional deterministic lab seed (NOT for key generation)")

    parser.add_argument("--siqs", action="store_true", help="Try experimental SIQS on composites up to 128 bits (requires sympy)")

    args = parser.parse_args()

    if args.rng_comparison_lab:

        if args.number is not None or args.key_generation_lab or args.timing_lab or args.defensive_lab or args.wiener_lab or args.broadcast_lab:

            parser.error("--rng-comparison-lab cannot be combined with another mode or number")

        if not rng_comparison_lab():

            parser.exit(1, "Randomness comparison failed\n")

        return

    if args.key_generation_lab:

        if args.number is not None or args.timing_lab or args.defensive_lab or args.wiener_lab or args.broadcast_lab:

            parser.error("--key-generation-lab cannot be combined with another mode or number")

        if not key_generation_lab():

            parser.exit(1, "Key-generation lab verification failed\n")

        return

    if args.timing_lab:

        if args.number is not None or args.defensive_lab or args.wiener_lab or args.broadcast_lab:

            parser.error("--timing-lab cannot be combined with another mode or number")

        timing_lab_demo()

        return

    if args.defensive_lab:

        if args.number is not None or args.wiener_lab or args.broadcast_lab:

            parser.error("--defensive-lab cannot be combined with another mode or number")

        if not defensive_lab_demo():

            parser.exit(1, "Defensive lab verification failed\n")

        return

    if args.wiener_lab:

        if args.number is not None or args.broadcast_lab:

            parser.error("--wiener-lab accepts no input number or other lab mode")

        if not wiener_lab_demo():

            parser.exit(1, "Wiener lab verification failed\n")

        return

    if args.broadcast_lab:

        if args.number is not None:

            parser.error("--broadcast-lab accepts no input number")

        if not broadcast_lab_demo():

            parser.exit(1, "Broadcast lab verification failed\n")

        return

    if args.number is None:

        parser.error("number is required unless --broadcast-lab is selected")

    try:

        factors = factor(args.number, args.seconds, args.max_bits,

                         args.pm1_bound, args.fermat_steps,

                         args.ecm_bound, args.ecm_curves, args.seed, args.siqs)

        if factors:

            print(f"{args.number} = " + " * ".join(map(str, factors)))

        else:

            print("1 has no prime factors")

        print("Verification:", math.prod(factors) == args.number)

        if any(p > 0 and p.bit_length() > 64 for p in factors):

            print("Note: factors above 64 bits are probable primes, not proven primes.")

    except (ValueError, FactorisationTimeout, RuntimeError) as exc:

        parser.exit(2, f"Error: {exc}\n")





if __name__ == "__main__":

    main()
