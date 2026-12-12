"""Builds judge cases for the passkey wallet v4: v3 gated on the quantum canary, with a WOTS+C
recovery key. Two fresh P-256 TEST keys, two deterministic WOTS+C TEST keys, full ScriptContexts and
each case's expected result from a model of the validator. Writes measure/v4/cases.json and
expected.json. Needs what gen/make_vectors_v3.py needs (a cardano-falcon-wallet checkout next to this
one, or CARDANO_FALCON_WALLET_OFFCHAIN).

    python3 gen/make_vectors_v4.py

Judge arguments per case: passkey (64 bytes), canary policy id (28), recovery key (48), context.
"""
import hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import make_vectors_v3 as v3
from make_vectors_v3 import *            # helpers, context builders, P-256 assertions
import wotsc_ref

v3.DOMAIN = b"BIKES/passkey-wallet/v4"   # intent_v2() reads it at call time
DOMAIN_V3 = b"BIKES/passkey-wallet/v3"
OUT = os.path.join(HERE, "..", "measure", "v4")
S = 640
CANARY = bytes.fromhex("742cfbac4a859e04bb4cd2e5addc7118aca64efd603227151c84145c")   # preprod canary policy
RECOVER = lambda sig: Constr(2, [sig])

def wots_key(label):
    """Deterministic TEST key from a label. Never use for funds."""
    seed = hashlib.sha256(b"passkey-wallet v4 test key " + label.encode()).digest()
    I = hashlib.sha256(seed + b"I").digest()[:16]
    xs = [hashlib.sha256(seed + bytes([i])).digest() for i in range(64)]
    ys = [wotsc_ref.chain(I, i, xs[i], 0, 15) for i in range(64)]
    return (I, xs), I + wotsc_ref.H(I + wotsc_ref.Q + wotsc_ref.D_PBLC + b"".join(ys))

def wots_sign(sk, msg): return wotsc_ref.sign(sk, msg, S)[0]

def canary_in(qty=1, policy=CANARY, name=b""):
    v = Map([(b"", Map([(b"", 2_000_000)])), (policy, Map([(name, qty)]))])
    return tx_in(out_ref(b"\xcc" * 32, 0), output(address(script_cred(b"\x5a" * 28)), v))

def with_refs(info, refs):
    f = list(info.fields); f[1] = list(refs); return Constr(0, f)

def has_canary(info, policy):
    for i in info.fields[1]:
        for p, names in i.fields[1].fields[1].pairs:
            if p == policy:
                q = dict(names.pairs).get(b"", 0)
                if q == 1: return True
                break
    return False

def model(passkey, canary, recovery, ctx):
    """The v4 validator's decision; True/False or ('p256', pk, msg, red) for the P-256 check."""
    need = model_needs(passkey, ctx)                     # v3 logic: True (defer) or the checker triple
    if need is True or need is False: return need
    info, red = ctx.fields[0], ctx.fields[1]
    msg = intent_v2(info)
    if red.tag == 0:
        return has_canary(info, canary) and check(passkey, msg, red)
    if red.tag == 2:
        info_cred = None
        sinfo = ctx.fields[2]
        if sinfo.tag == 1: info_cred = pay_cred(next(i for i in info.fields[0] if i.fields[0] == sinfo.fields[0]))
        elif sinfo.tag == 2: info_cred = sinfo.fields[0]
        elif sinfo.tag == 3: info_cred = sinfo.fields[1].fields[0]
        elif sinfo.tag == 4: info_cred = sinfo.fields[0].fields[0]
        to_self = any(o.fields[0].fields[0] == info_cred for o in info.fields[2])
        return (not to_self) and wotsc_ref.verify(recovery, msg, red.fields[0], S)
    return False

if __name__ == "__main__":
    A, B = keypair(), keypair()
    R, R2 = wots_key("r"), wots_key("r2")
    pk_a, rec = A[1], R[1]
    FRESH = b"\xfe" * 28
    fresh_out = lambda n: output(address(script_cred(FRESH), script_cred(FRESH)), lovelace(n))
    sp = lambda n: spend_info(out_ref(TXID, n))
    CAN = [canary_in()]

    def build(t, refs):
        reds = []
        for i in t["ins"]:
            if pay_cred(i) in (WC, OC): reds.append((purpose(P_SPEND, i.fields[0]), DELEGATE))
        for k, c in enumerate(t.get("certs", [])): reds.append((purpose(P_CERT, k, c), DELEGATE))
        for c, _ in t.get("wdrl", []): reds.append((purpose(P_REWARD, c), DELEGATE))
        for v, _ in t.get("votes", []): reds.append((purpose(P_VOTE, v), DELEGATE))
        info = info_v2(t["ins"], t["outs"], t["fee"], reds, t.get("certs", ()), t.get("wdrl", ()), t.get("votes", ()),
                       t.get("valid"))
        return with_refs(info, refs)
    def signed(info, signer, red):
        f = list(info.fields); f[9] = Map([(p, red if p == signer else r) for p, r in info.fields[9].pairs])
        return Constr(0, f)
    def tampered_p256(red):
        a = list(red.fields[0].fields); s = bytearray(a[2]); s[40] ^= 1; a[2] = bytes(s)
        return Constr(0, [Constr(0, a)])
    def tampered_wots(red):
        s = bytearray(red.fields[0]); s[100] ^= 1; return RECOVER(bytes(s))

    pay = dict(ins=[wallet_in(0, 50)], outs=[key_out(PAYEE, 10_000_000), wallet_out(39_100_000)], fee=900_000,
               valid=interval(1_700_000_000_000, 1_700_000_600_000))
    pay_signer = purpose(P_SPEND, out_ref(TXID, 0))
    info_pay = build(pay, CAN)
    sig_pay = assertion(A, intent_v2(info_pay))
    # The same payment approved under v3's tag: refused.
    v3.DOMAIN = DOMAIN_V3; sig_pay_v3 = assertion(A, intent_v2(info_pay)); v3.DOMAIN = b"BIKES/passkey-wallet/v4"
    # The canary claimed: no reference input. The passkey signs this transaction, and is still refused.
    info_pay_nc = build(pay, [])
    sig_pay_nc = assertion(A, intent_v2(info_pay_nc))
    info_pay_q2 = build(pay, [canary_in(qty=2)]); sig_pay_q2 = assertion(A, intent_v2(info_pay_q2))
    info_pay_wp = build(pay, [canary_in(policy=b"\x13" * 28)]); sig_pay_wp = assertion(A, intent_v2(info_pay_wp))
    info_pay_nm = build(pay, [canary_in(name=b"x")]); sig_pay_nm = assertion(A, intent_v2(info_pay_nm))

    # Recovery: sweep two wallet inputs to a fresh wallet and deregister the stake and DRep credentials.
    sweep = dict(ins=[wallet_in(1, 20), wallet_in(2, 30), fund_in(4, 10)],
                 outs=[fresh_out(549_100_000), key_out(FUNDER, 10_000_000)], fee=900_000,
                 certs=[unreg_drep(WC, 500_000_000), unreg_staking(WC, 2_000_000)])
    sweep_signer = purpose(P_SPEND, out_ref(TXID, 1))
    info_sweep = build(sweep, [])
    sig_sweep = RECOVER(wots_sign(R[0], intent_v2(info_sweep)))
    info_sweep_c = build(sweep, CAN)
    sig_sweep_c = RECOVER(wots_sign(R[0], intent_v2(info_sweep_c)))
    # Change back to the wallet: refused, even with a good recovery signature.
    back = dict(sweep, outs=[wallet_out(39_100_000), fresh_out(510_000_000), key_out(FUNDER, 10_000_000)])
    info_back = build(back, [])
    sig_back = RECOVER(wots_sign(R[0], intent_v2(info_back)))
    # Withdraw rewards with the recovery key (no wallet input): the withdrawal is the checker.
    wd = dict(ins=[fund_in(2, 10)], outs=[key_out(FUNDER, 9_100_000)], fee=900_000, wdrl=[(WC, 0)])
    wd_signer = purpose(P_REWARD, WC)
    info_wd = build(wd, [])
    sig_wd = RECOVER(wots_sign(R[0], intent_v2(info_wd)))
    # The passkey still works for a withdrawal while the canary stands.
    info_wd_c = build(wd, CAN); sig_wd_c = assertion(A, intent_v2(info_wd_c))

    P = lambda info, signer, red: signed(info, signer, red)
    cases = [
        ("pay", pk_a, rec, run_as(P(info_pay, pay_signer, sig_pay), sp(0))),
        ("pay-delegate-defers", pk_a, rec, run_as(P(build(dict(pay, ins=[wallet_in(0, 50), wallet_in(3, 1)]), CAN),
                                                     pay_signer, DELEGATE), sp(3))),
        ("pay-no-canary", pk_a, rec, run_as(P(info_pay_nc, pay_signer, sig_pay_nc), sp(0))),
        ("pay-canary-quantity-2", pk_a, rec, run_as(P(info_pay_q2, pay_signer, sig_pay_q2), sp(0))),
        ("pay-canary-wrong-policy", pk_a, rec, run_as(P(info_pay_wp, pay_signer, sig_pay_wp), sp(0))),
        ("pay-canary-wrong-name", pk_a, rec, run_as(P(info_pay_nm, pay_signer, sig_pay_nm), sp(0))),
        ("pay-tampered-signature", pk_a, rec, run_as(P(info_pay, pay_signer, tampered_p256(sig_pay)), sp(0))),
        ("pay-other-key", B[1], rec, run_as(P(info_pay, pay_signer, sig_pay), sp(0))),
        ("pay-v3-signature", pk_a, rec, run_as(P(info_pay, pay_signer, sig_pay_v3), sp(0))),
        ("pay-delegate-on-checker", pk_a, rec, run_as(P(info_pay, pay_signer, DELEGATE), sp(0))),
        ("pay-recovery-signature-on-passkey-tx", pk_a, rec,
         run_as(P(info_pay, pay_signer, RECOVER(wots_sign(R[0], intent_v2(info_pay)))), sp(0))),
        ("recover-sweep-canary-gone", pk_a, rec, run_as(P(info_sweep, sweep_signer, sig_sweep), sp(1))),
        ("recover-sweep-second-input-defers", pk_a, rec, run_as(P(info_sweep, sweep_signer, sig_sweep), sp(2))),
        ("recover-sweep-certificate-defers", pk_a, rec,
         run_as(P(info_sweep, sweep_signer, sig_sweep), Constr(P_CERT, [0, sweep["certs"][0]]))),
        ("recover-sweep-canary-standing", pk_a, rec, run_as(P(info_sweep_c, sweep_signer, sig_sweep_c), sp(1))),
        ("recover-change-to-wallet", pk_a, rec, run_as(P(info_back, sweep_signer, sig_back), sp(1))),
        ("recover-tampered", pk_a, rec, run_as(P(info_sweep, sweep_signer, tampered_wots(sig_sweep)), sp(1))),
        ("recover-other-recovery-key", pk_a, R2[1], run_as(P(info_sweep, sweep_signer, sig_sweep), sp(1))),
        ("recover-signature-for-other-tx", pk_a, rec, run_as(P(info_sweep, sweep_signer, sig_back), sp(1))),
        ("recover-short-signature", pk_a, rec, run_as(P(info_sweep, sweep_signer, RECOVER(sig_sweep.fields[0][:-1])), sp(1))),
        ("recover-withdraw", pk_a, rec, run_as(P(info_wd, wd_signer, sig_wd), Constr(P_REWARD, [WC]))),
        ("passkey-withdraw-canary-standing", pk_a, rec, run_as(P(info_wd_c, wd_signer, sig_wd_c), Constr(P_REWARD, [WC]))),
        ("minting-refused", pk_a, rec, Constr(0, [P(info_pay, pay_signer, sig_pay), DELEGATE, Constr(0, [W])])),
    ]
    needs = {cid: model(pk, CANARY, r, c) for cid, pk, r, c in cases}
    os.makedirs(OUT, exist_ok=True)
    out = {"cases": [{"id": cid, "args": [{"bytes": pk.hex()}, {"bytes": CANARY.hex()}, {"bytes": r.hex()},
                                          {"cbor": encode(c).hex()}]} for cid, pk, r, c in cases]}
    json.dump(out, open(os.path.join(OUT, "cases.json"), "w"), indent=0)
    json.dump(needs, open(os.path.join(OUT, "expected.json"), "w"), indent=1)
    for cid, v in needs.items(): print(f"{cid:44s} {'accept' if v else 'reject'}")
