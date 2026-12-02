"""Ed25519 with the CBAP-1 Section 5.2 restrictions, in pure Python from RFC 8032.

verify() returns (ok, failed_subcondition) where subconditions are numbered 1..6
as in the draft: A decode, R decode, S < L, A prime-order non-identity,
R prime-order non-identity, uncofactored equation.
"""
import hashlib

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p - 2, p)) % p
SQRT_M1 = pow(2, (p - 1) // 4, p)
IDENT = (0, 1, 1, 0)


def _add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = 2 * d * T1 * T2 % p
    D = 2 * Z1 * Z2 % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _mul(s, P):
    Q = IDENT
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def _is_ident(P):
    return _eq(P, IDENT)


def _recover_x(y, sign):
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * SQRT_M1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


def decode_point(b):
    """RFC 8032 5.1.3 strict: y < p, no x=0 with sign 1, no repair."""
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    if y >= p:
        return None
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def encode_point(P):
    zi = pow(P[2], p - 2, p)
    x, y = P[0] * zi % p, P[1] * zi % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


By = 4 * pow(5, p - 2, p) % p
Bx = _recover_x(By, 0)
B = (Bx, By, 1, Bx * By % p)


def verify(pub32, msg, sig64):
    A = decode_point(pub32)
    if A is None:
        return False, 1
    R = decode_point(sig64[:32])
    if R is None:
        return False, 2
    S = int.from_bytes(sig64[32:], "little")
    if not (0 <= S < L):
        return False, 3
    if not _is_ident(_mul(L, A)) or _is_ident(A):
        return False, 4
    if not _is_ident(_mul(L, R)) or _is_ident(R):
        return False, 5
    k = int.from_bytes(hashlib.sha512(sig64[:32] + pub32 + msg).digest(), "little") % L
    if not _eq(_mul(S, B), _add(R, _mul(k, A))):
        return False, 6
    return True, None


# --- signing (producer side for building test bundles) ---
def secret_expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed):
    a, _ = secret_expand(seed)
    return encode_point(_mul(a, B))


def sign(seed, msg):
    a, prefix = secret_expand(seed)
    A = encode_point(_mul(a, B))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L
    Rs = encode_point(_mul(r, B))
    h = int.from_bytes(hashlib.sha512(Rs + A + msg).digest(), "little") % L
    s = (r + h * a) % L
    return Rs + s.to_bytes(32, "little")
