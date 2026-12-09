"""Judge cases for lib/p256h_entry.ak: the 6 conformance keys (valid low-s and high-s, and the
tampered cases) plus 20 fresh signatures. Writes measure/p256h/cases.json and expected.json."""
import hashlib, json, os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from p256_half import n, plain_verify, hints
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

def case(cid, qx, qy, e, r, s):
    h = hints(qx, qy, e, r, s)
    args = [{"bytes": (qx.to_bytes(32, "big") + qy.to_bytes(32, "big")).hex()}, {"bytes": e.to_bytes(32, "big").hex()},
            {"bytes": (r.to_bytes(32, "big") + (s % (1 << 256)).to_bytes(32, "big")).hex()},
            {"int": str(h["w"])}, {"int": str(h["rx"])}, {"int": str(h["ry"])}, {"int": str(h["v1"])}, {"int": str(h["v2"])}] + [{"int": str(i)} for i in h["inv"]]
    return {"id": cid, "args": args}, plain_verify(qx, qy, e, r, s)

V = json.load(open(sys.argv[1]))
cases, exp = [], {}
for k, v in enumerate(V):
    e = int(v["h"], 16); qx, qy, r, s = v["qx"], v["qy"], v["r"], v["s"]
    for name, a in [("ok", (qx, qy, e, r, s)), ("high_s", (qx, qy, e, r, v["hs"])), ("bad_s", (qx, qy, e, r, s ^ 4)),
                    ("bad_r", (qx, qy, e, r ^ 2, s)), ("bad_hash", (qx, qy, e ^ 1, r, s))]:
        c, ok = case(f"v{k}_{name}", *a); cases.append(c); exp[c["id"]] = ok
rng = random.Random(11)
for k in range(20):
    sk = ec.generate_private_key(ec.SECP256R1()); pn = sk.public_key().public_numbers()
    msg = rng.randbytes(32); r, s = decode_dss_signature(sk.sign(msg, ec.ECDSA(hashes.SHA256())))
    c, ok = case(f"fresh{k}", pn.x, pn.y, int.from_bytes(hashlib.sha256(msg).digest(), "big"), r, s)
    cases.append(c); exp[c["id"]] = ok
out = os.path.join(HERE, "..", "measure", "p256h")
json.dump({"cases": cases}, open(os.path.join(out, "cases.json"), "w"))
json.dump(exp, open(os.path.join(out, "expected.json"), "w"), indent=1)
print(len(cases), "cases,", sum(exp.values()), "valid")
