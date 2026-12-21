"""Verified offline weak-RSA recovery. No remote oracle or general RSA break."""
import math
import hashlib
import time


def factors_from_phi(n, phi):
    total = n - phi + 1
    delta = total * total - 4 * n
    if delta < 0:
        return None
    root = math.isqrt(delta)
    if root * root != delta or (total + root) % 2:
        return None
    p, q = (total + root) // 2, (total - root) // 2
    return (p, q) if p > 1 and q > 1 and p != q and p * q == n else None


def wiener(n, e, *, deadline=None):
    """Continued-fraction small-d attack; NOT the N^0.287 lattice attack.

    Returns factors only after exact product verification. A miss is inconclusive.
    """
    if (isinstance(n, bool) or not isinstance(n, int)
            or isinstance(e, bool) or not isinstance(e, int)
            or n < 4 or not 1 < e < n):
        raise ValueError("Require n >= 4 and 1 < e < n")
    numerator, denominator = e, n
    h0, h1, k0, k1 = 0, 1, 1, 0
    while denominator:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("recovery budget exhausted")
        a, remainder = divmod(numerator, denominator)
        numerator, denominator = denominator, remainder
        h0, h1 = h1, a * h1 + h0
        k0, k1 = k1, a * k1 + k0
        k, d = h1, k1
        if k and (e * d - 1) % k == 0:
            result = factors_from_phi(n, (e * d - 1) // k)
            if result:
                return result
    return None


def shared_factor(n, peer_n):
    if (isinstance(n, bool) or not isinstance(n, int)
            or isinstance(peer_n, bool) or not isinstance(peer_n, int)):
        raise ValueError("Moduli must be integers")
    if n < 4 or peer_n < 4:
        raise ValueError("Moduli must be >= 4")
    divisor = math.gcd(n, peer_n)
    if 1 < divisor < n:
        return divisor, n // divisor
    return None


def roca_fingerprint(n):
    """Small-prime subgroup fingerprint, not ROCA factorisation or proof.

    Infineon primes have p = 65537^a mod M. Their products inherit
    subgroup membership modulo each small prime. Matches can be false positives.
    """
    if n < 3:
        raise ValueError("Modulus must be >=3")
    primes = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
              53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107,
              109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167)
    for prime in primes:
        residues, value = set(), 1
        while value not in residues:
            residues.add(value)
            value = value * 65537 % prime
        if n % prime not in residues:
            return False
    return True


def recover(n, e, seconds=5, peer_n=None):
    from factor_engine import load_engine
    engine = load_engine()
    if (isinstance(n, bool) or not isinstance(n, int)
            or isinstance(e, bool) or not isinstance(e, int)):
        raise ValueError("RSA modulus and exponent must be integers")
    if peer_n is not None and (
            isinstance(peer_n, bool) or not isinstance(peer_n, int)):
        raise ValueError("Peer modulus must be an integer")
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise ValueError("Require <=8192-bit n, 1 < e < n and 0 < seconds <= 60")
    if n.bit_length() > 8192 or not 1 < e < n or not math.isfinite(seconds) or not 0 < seconds <= 60:
        raise ValueError("Require <=8192-bit n, 1 < e < n and 0 < seconds <= 60")
    deadline = time.monotonic() + seconds
    attempts = []
    try:
        result = _recover(n, e, deadline, peer_n, engine, attempts)
    except (TimeoutError, engine.FactorisationTimeout):
        result = {"status": "inconclusive", "method": attempts[-1]["method"] if attempts else "recovery", "reason": "budget exhausted"}
        if attempts and attempts[-1]["outcome"] == "started":
            attempts[-1]["outcome"] = "budget exhausted"
    result["attempts"] = attempts
    return result


def _recover(n, e, deadline, peer_n, engine, attempts):
    engine.check_deadline(deadline)
    parts = None
    if peer_n is not None:
        attempts.append({"method": "shared prime GCD", "outcome": "started"})
        parts = shared_factor(n, peer_n)
        attempts[-1]["outcome"] = "candidate" if parts is not None else "no candidate"
    engine.check_deadline(deadline)
    method = "shared prime GCD"
    if parts is None:
        attempts.append({"method": "Wiener continued fractions", "outcome": "started"})
        parts, method = wiener(n, e, deadline=deadline), "Wiener continued fractions"
        attempts[-1]["outcome"] = "candidate" if parts is not None else "no candidate"
    if parts is None:
        method = "bounded factorisation"
        engine.check_deadline(deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("recovery budget exhausted")
        attempts.append({"method": method, "outcome": "started"})
        parts = engine.factor(n, seconds=remaining, max_bits=8192)
        attempts[-1]["outcome"] = "candidate"
    if len(parts) != 2 or parts[0] == parts[1] or math.prod(parts) != n:
        return {"status": "inconclusive", "method": method, "reason": "not two distinct prime factors"}
    if not all(engine.is_probable_prime(p, deadline=deadline) for p in parts):
        return {"status": "inconclusive", "method": method, "reason": "primality check failed"}
    p, q = sorted(parts, reverse=True)
    lam = math.lcm(p - 1, q - 1)
    if math.gcd(e, lam) != 1:
        return {"status": "inconclusive", "method": method,
                "reason": "public exponent is not invertible for the recovered factors"}
    d = pow(e, -1, lam)
    # Validate public/private operation on several representatives.
    if not all(pow(pow(m, e, n), d, n) == m for m in (0, 1, 2, n - 1)):
        raise ValueError("Recovered key failed round-trip verification")
    engine.check_deadline(deadline)
    return {"status": "recovered", "method": method, "p": p, "q": q, "d": d, "n": n, "e": e}


def evidence_record(n, e, seconds, result, elapsed, peer_n=None):
    """Return shareable metadata without factors, private exponents or plaintext."""
    def fingerprint(value):
        return hashlib.sha256(str(value).encode("ascii")).hexdigest()
    return {"schema_version": 1, "input_sha256_decimal_n": fingerprint(n),
            "public_exponent": e, "peer_sha256_decimal_n": fingerprint(peer_n) if peer_n is not None else None,
            "budget_seconds": seconds, "elapsed_seconds": elapsed,
            "status": result["status"], "method": result["method"], "attempts": result.get("attempts", []),
            "reason": result.get("reason"),
            "verification": "two distinct probable primes, product and public/private round trips checked" if result["status"] == "recovered" else "not established"}
