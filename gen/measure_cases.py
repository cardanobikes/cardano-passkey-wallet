"""Writes the judge inputs for the wallet: measure/wallet_spend.json (the validator from
plutus.json, unapplied) and measure/cases.json with expected.json, from the ScriptContexts that
`aiken check -m "wallet.{show_contexts}"` traces (pass its output as the argument)."""
import json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("CARDANO_FALCON_WALLET_OFFCHAIN", os.path.join(HERE, "..", "..", "cardano-falcon-wallet", "offchain")))
from pdata import Constr, decode, encode

root = os.path.join(HERE, "..")
text = re.sub(r"\x1b\[[0-9;]*m", "", open(sys.argv[1]).read())
ctx = {k: v for k, v in re.findall(r"(ctx_[a-z_0-9]+): h'([0-9a-fA-F]+)'", text)}
assert set(ctx) == {"ctx_pay", "ctx_consolidate_1", "ctx_consolidate_2", "ctx_pay_real"}, sorted(ctx)
key = lambda f, name: re.search(rf'pub const {name} = #"([0-9a-f]{{128}})"', open(os.path.join(root, "lib", f)).read()).group(1)
pk1, pk_real = key("wallet_vectors.ak", "passkey_1"), key("real_passkey.ak", "passkey_real")

def tampered(h):
    c = decode(bytes.fromhex(h))
    a = c.fields[1].fields[0]                          # Authorize(Assertion { .. })
    sig = bytearray(a.fields[2]); sig[40] ^= 1
    a.fields[2] = bytes(sig)
    return encode(c).hex()

cases = [("pay", pk1, ctx["ctx_pay"], True), ("consolidate-first-input", pk1, ctx["ctx_consolidate_1"], True),
         ("consolidate-other-input", pk1, ctx["ctx_consolidate_2"], True),
         ("pay-tampered-signature", pk1, tampered(ctx["ctx_pay"]), False),
         ("pay-real-touch-id", pk_real, ctx["ctx_pay_real"], True)]
json.dump({"cases": [{"id": i, "args": [{"bytes": k}, {"cbor": c}]} for i, k, c, _ in cases]},
          open(os.path.join(root, "measure", "cases.json"), "w"), indent=0)
json.dump({i: e for i, _, _, e in cases}, open(os.path.join(root, "measure", "expected.json"), "w"), indent=1)
bp = json.load(open(os.path.join(root, "plutus.json")))
code = next(v for v in bp["validators"] if v["title"] == "wallet.wallet.spend")["compiledCode"]
json.dump({"compiledCode": code}, open(os.path.join(root, "measure", "wallet_spend.json"), "w"))
print(len(cases), "cases; validator", len(code) // 2, "bytes")
