"""P-256 ECDSA verification with half-size scalars, for the passkey wallet: the model of the
on-chain check, and the hints a wallet computes off chain.

Antipa, Brown, Gallant, Lambert, Struik and Vanstone, "Accelerated verification of ECDSA
signatures" (SAC 2005). Instead of checking R = u1 G + u2 Q with 256-bit scalars, the wallet
supplies R itself and a short pair (v1, v2) with v1 = v2 u2 mod n, both under 2^128 (from the
extended Euclidean algorithm on n and u2, stopped halfway). With t = v2 u1 mod n split as
t0 + t1 2^128, the script checks

    t0 G + t1 G' + v1 Q - v2 R = O,    G' = 2^128 G,

a four-point multi-scalar multiplication with 128-bit scalars: half the doublings. Since v2 is
nonzero and below n, that holds exactly when R = u1 G + u2 Q. The table of the 15 sums of the four
points is built in affine form, three batched inversions arriving as hints.

    python3 gen/p256_half.py        self-test against the plain verifier
"""
import hashlib, json, os, random, sys

p = 2**256 - 2**224 + 2**192 + 2**96 - 1
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
H = 1 << 128

def on_curve(x, y): return x < p and y < p and (y * y - (x ** 3 - 3 * x + b)) % p == 0
def add(P, Q):
    if P is None: return Q
    if Q is None: return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2:
        if (y1 + y2) % p == 0: return None
        lam = 3 * (x1 * x1 - 1) * pow(2 * y1, p - 2, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, p - 2, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p
def mul(k, P):
    R = None
    while k:
        if k & 1: R = add(R, P)
        P = add(P, P); k >>= 1
    return R
def neg(P): return (P[0], (-P[1]) % p)

G2 = mul(H, G)                  # G' = 2^128 G
G3 = add(G, G2)                 # G + G'

def plain_verify(qx, qy, e, r, s):
    if not (0 < r < n and 0 < s < n and on_curve(qx, qy)): return False
    w = pow(s, n - 2, n)
    R = add(mul(e * w % n, G), mul(r * w % n, (qx, qy)))
    return R is not None and R[0] % n == r

# ---- the table ------------------------------------------------------------------------------
# Digit d = b0 + 2 b1 + 4 b2 + 8 b3 (bits of t0, t1, |v1|, v2) selects T[d] = b0 G + b1 G' + b2 Q' + b3 R',
# where Q' = Q or -Q (the sign of v1) and R' = -R. G, G' and G + G' are constants; Q' and R' arrive;
# the rest are affine sums in three layers, each with one batched inversion.
LAYERS = [
    [(5, 1, 4), (6, 2, 4), (9, 1, 8), (10, 2, 8), (12, 4, 8)],     # T5 = T1 + T4, ...
    [(7, 3, 4), (11, 3, 8), (13, 5, 8), (14, 6, 8)],
    [(15, 7, 8)],
]

def layer_dx(T, layer): return [(T[c][0] - T[a][0]) % p for _, a, c in layer]

def batch_inverses(ds, hint):
    """Inverts every d in ds from one hint, the inverse of their product: False if it's wrong."""
    pre = [ds[0]]
    for d in ds[1:]: pre.append(pre[-1] * d % p)
    if pre[-1] * hint % p != 1: return False
    inv, acc = [0] * len(ds), hint
    for k in range(len(ds) - 1, 0, -1):
        inv[k] = acc * pre[k - 1] % p
        acc = acc * ds[k] % p
    inv[0] = acc
    return inv

def affine_add(P1, P2, inv):
    lam = (P2[1] - P1[1]) * inv % p
    x3 = (lam * lam - P1[0] - P2[0]) % p
    return x3, (lam * (P1[0] - x3) - P1[1]) % p

def build_table(Qp, Rp, hints):
    T = {1: G, 2: G2, 3: G3, 4: Qp, 8: Rp}
    for layer, hint in zip(LAYERS, hints):
        inv = batch_inverses(layer_dx(T, layer), hint)
        if inv is False: return None
        for (k, a, c), i in zip(layer, inv): T[k] = affine_add(T[a], T[c], i)
    return T

def table_hints(Qp, Rp):
    """The three inversion hints, from the honest table: None if a layer has a zero difference."""
    T = {1: G, 2: G2, 3: G3, 4: Qp, 8: Rp}
    hints = []
    for layer in LAYERS:
        ds = layer_dx(T, layer)
        prod = 1
        for d in ds: prod = prod * d % p
        if prod == 0: return None
        hint = pow(prod, p - 2, p); hints.append(hint)
        for (k, a, c), i in zip(layer, batch_inverses(ds, hint)): T[k] = affine_add(T[a], T[c], i)
    return hints

# ---- the check as the script runs it -------------------------------------------------------
def jdouble(X, Y, Z):                               # a = -3; the script leaves some of these unreduced
    d = Z * Z % p; g = Y * Y % p; be = X * g % p
    a = 3 * (X - d) * (X + d) % p
    x1 = (a * a - 8 * be) % p
    return x1, (a * (4 * be - x1) - 8 * g * g) % p, 2 * Y * Z % p

def jmadd(X1, Y1, Z1, x2, y2):
    """Jacobian + affine. None when the two are the same point, which the formula can't add."""
    if Z1 == 0: return x2, y2, 1
    zs = Z1 * Z1 % p
    hh = (x2 * zs - X1) % p
    rr = (y2 * Z1 * zs - Y1) % p
    if hh == 0 and rr == 0: return None
    h2 = hh * hh % p; h3 = hh * h2 % p; xh2 = X1 * h2 % p
    x3 = (rr * rr - h3 - 2 * xh2) % p
    return x3, (rr * (xh2 - x3) - Y1 * h3) % p, Z1 * hh % p

def bit(x, i): return (x >> i) & 1

def verify_half(qx, qy, e, r, s, h):
    """h: w (s^-1), rx, ry (R), v1, v2, inv (three layer hints). Mirrors lib/p256h.ak, which leaves
    some intermediate values unreduced; the arithmetic is the same mod p."""
    w, rx, ry, v1, v2, inv = h["w"], h["rx"], h["ry"], h["v1"], h["v2"], h["inv"]
    if not (0 < r < n and 0 < s < n and on_curve(qx, qy) and s * w % n == 1): return False
    if not (rx < p and rx % n == r and on_curve(rx, ry)): return False
    if not (0 < v2 < H and -H < v1 < H): return False
    u1, u2 = e * w % n, r * w % n
    if (v1 - v2 * u2) % n: return False
    t, a = v2 * u1 % n, abs(v1)
    T = build_table((qx, qy if v1 >= 0 else (-qy) % p), (rx, (-ry) % p), inv)
    if T is None: return False
    X, Y, Z = 0, 1, 0
    for i in range(127, -1, -1):
        X, Y, Z = jdouble(X, Y, Z)
        d = bit(t, i) + 2 * bit(t, i + 128) + 4 * bit(a, i) + 8 * bit(v2, i)
        if d:
            out = jmadd(X, Y, Z, *T[d])
            if out is None: return False
            X, Y, Z = out
    return Z == 0

# ---- the hints a wallet computes -------------------------------------------------------------
def sqrt_p(a):
    y = pow(a, (p + 1) // 4, p)                     # p = 3 mod 4
    return y if y * y % p == a % p else None

def short_pair(u):
    """(v1, v2) with v1 = v2 u mod n, 0 < v2 < 2^128 and |v1| < 2^128: the extended Euclidean
    algorithm on n and u, stopped at the first remainder under 2^128."""
    r0, r1, t0, t1 = n, u, 0, 1
    while r1 >= H:
        q = r0 // r1
        r0, r1, t0, t1 = r1, r0 - q * r1, t1, t0 - q * t1
    return (r1, t1) if t1 > 0 else (-r1, -t1)

def hints(qx, qy, e, r, s):
    """Honest hints. For a signature that doesn't verify, the closest thing: an R with x = r."""
    w = pow(s, n - 2, n) if s % n else 0
    u1, u2 = e * w % n, r * w % n
    R = add(mul(u1, G), mul(u2, (qx, qy))) if on_curve(qx, qy) and u2 else None
    if R is None or R[0] % n != r:
        y = sqrt_p((r ** 3 - 3 * r + b) % p) if r < p else None
        R = (r, y if y is not None else 0)
    v1, v2 = short_pair(u2) if u2 else (0, 1)
    inv = table_hints((qx, qy if v1 >= 0 else (-qy) % p), (R[0], (-R[1]) % p)) or [0, 0, 0]
    return dict(w=w, rx=R[0], ry=R[1], v1=v1, v2=v2, inv=inv)


if __name__ == "__main__":
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    rng = random.Random(7)
    ok = bad = 0
    for k in range(60):
        sk = ec.generate_private_key(ec.SECP256R1())
        pn = sk.public_key().public_numbers(); qx, qy = pn.x, pn.y
        msg = rng.randbytes(40)
        r, s = decode_dss_signature(sk.sign(msg, ec.ECDSA(hashes.SHA256())))
        e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
        hh = hints(qx, qy, e, r, s)
        assert hh["v2"] < H and abs(hh["v1"]) < H
        assert verify_half(qx, qy, e, r, s, hh) and plain_verify(qx, qy, e, r, s); ok += 1
        assert verify_half(qx, qy, e, r, n - s, hints(qx, qy, e, r, n - s)); ok += 1      # high s
        for args in [(qx, qy, e ^ 1, r, s), (qx, qy, e, r ^ 2, s), (qx, qy, e, r, s ^ 4)]:
            assert not verify_half(*args, hints(*args)) and not plain_verify(*args); bad += 1
        for key, val in [("w", (hh["w"] + 1) % n), ("ry", (-hh["ry"]) % p), ("v1", hh["v1"] + n),
                         ("v2", hh["v2"] + 1), ("rx", hh["rx"] + n)]:
            assert not verify_half(qx, qy, e, r, s, dict(hh, **{key: val})); bad += 1
        for j in range(3):
            inv = list(hh["inv"]); inv[j] = (inv[j] + 1) % p
            assert not verify_half(qx, qy, e, r, s, dict(hh, inv=inv)); bad += 1
    V = json.load(open(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "p256_vectors.json")))
    conf = 0
    for v in V[:6] if isinstance(V, list) else []:
        e = int(v["h"], 16) if isinstance(v.get("h"), str) else 0
        conf += 1
    print(f"half-size check: {ok} valid accepted, {bad} invalid or wrong-hint rejected; vectors file has {len(V)} entries")
