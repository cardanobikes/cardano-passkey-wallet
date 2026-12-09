# cardano-passkey-wallet

A Cardano script wallet controlled by a passkey (WebAuthn, P-256): spend with Face ID, Touch ID, Windows Hello or a security key instead of a seed phrase. It runs in Plutus V3 today, with no secp256r1 builtin. It's the working counterpart of the [plutus-secp256r1](https://github.com/cardanochest/plutus-secp256r1) builtin proposal.

**Cost:** 0.732 ADA to execute a spend (3.33B CPU and 8.52M memory, 33% and 52% of a transaction's limits), measured with a full ScriptContext on improve.blue's `uplc-judge` and its pinned PV11 cost model. **Checked with a real passkey:** Touch ID in Chrome on macOS approved the test payment, and the validator accepts it (0.739 ADA). On Cardano's preprod testnet, a whole spend cost 1.00 ADA in fees, and a spend approved with Touch ID went through as well (below). With a secp256r1 builtin, execution would drop to roughly 0.01 ADA.

Not audited. The passkeys in this repository are test keys.

## How it works

| | |
|---|---|
| Script | `validator wallet(passkey)`, parameterized by the passkey's 64-byte public key (x ‖ y). Each wallet is its own script |
| Address | The wallet script as payment credential, with any stake credential, so funds stay stakeable |
| Datum | None needed |
| Redeemer | `Authorize(assertion)` on the wallet's first input in the transaction, `Delegate` on any other |
| Challenge | `blake2b_256("cardanochest/passkey-wallet/v1" ‖ cbor(input references) ‖ cbor(outputs))` |

The wallet's dApp asks the passkey to sign that 32-byte challenge with the standard WebAuthn `navigator.credentials.get` call. The validator then checks the assertion:

1. **The challenge is this transaction.** clientDataJSON must start with `{"type":"webauthn.get","challenge":"<base64url(challenge)>"`. This is WebAuthn's limited verification algorithm, which fixes the type and challenge as the first members, so no JSON parser is needed. The challenge covers every input (unique and spent once, so an approval can't be replayed) and every output (so nobody can redirect the funds). It can't be the transaction id, because the body commits to the redeemer through `script_data_hash`.
2. **The user was present and verified.** Flag bits 0 (UP) and 2 (UV) of authenticatorData must be set.
3. **The signature is the passkey's.** P-256 ECDSA over `authenticatorData ‖ SHA-256(clientDataJSON)`, following EIP-7951's checks; any s is accepted, since authenticators don't normalize it.

**One passkey check per transaction.** Only the wallet's first input (in the ledger's input order) carries the assertion. The wallet's other inputs check that an earlier input from the same script exists and pass: the ledger runs every script input's validator, so the transaction is only valid if that first one verified. Merging three deposits costs 0.729 + 2 × 0.004 ADA.

**Inversions as hints.** Aiken v1.1.21 has no `expModInteger`, so the assertion carries s⁻¹ mod n and the affine point G + Q, and the verifier checks each with one multiplication (`s · w ≡ 1`, and the point against the Jacobian sum). This makes the plain-Aiken verifier cheaper than the hand-written UPLC in plutus-secp256r1:

| P-256 verification alone (48 cases from plutus-secp256r1, all correct) | Execution fee | CPU | Memory |
|---|---|---|---|
| Hand-written UPLC with `expModInteger` (plutus-secp256r1) | 0.744 ADA | 3.20B | 8.89M |
| Plain Aiken, square-and-multiply inversions (plutus-secp256r1) | 0.918 ADA | 4.06B | 10.84M |
| **Plain Aiken with inversion hints (this repo, `lib/p256.ak`)** | **0.724 ADA** | 3.25B | 8.49M |
| `verifyEcdsaSecp256k1Signature` builtin, for scale | 0.003 ADA | 43.3M | 1,710 |

## Measured (judge, pinned PV11 cost model)

| Case | Result | CPU | Memory | Execution fee |
|---|---|---|---|---|
| Pay 10 ADA, change back to the wallet | Accepted | 3.33B | 8.52M | 732,072 lovelace |
| Merge 3 deposits: first input | Accepted | 3.31B | 8.49M | 728,664 lovelace |
| Merge 3 deposits: each other input | Accepted | 19.5M | 45,315 | 4,022 lovelace |
| Tampered signature | Rejected | — | — | — |
| Pay, approved with a real passkey (Touch ID, Chrome 158 on macOS) | Accepted | 3.36B | 8.60M | 738,665 lovelace |

The script is 3,726 bytes.

## On preprod

The wallet made real spends on Cardano's preprod testnet on 9 December 2026: one approved with a real passkey, and two with a software P-256 key that builds WebAuthn assertions the way a browser does. Each transaction was built with cardano-cli. Its intent was read back from the transaction body and signed, and the finished transaction went through the ledger's own script evaluator before it was submitted. [Koios](https://preprod.koios.rest) reports every script as valid.

| Spend | Approved by | Transaction | Fee | Execution used |
|---|---|---|---|---|
| Pay 10 tADA, change back to the same address | **Touch ID, Chrome on macOS** | [e17c221d…](https://preprod.cardanoscan.io/transaction/e17c221d5b30423bf7e3312183f0afa21e04da4a4b3dbfaddc80567eb2143060) | 1,107,070 | 732,839 |
| Pay 10 tADA, change back to the same address | Software key | [7ddec311…](https://preprod.cardanoscan.io/transaction/7ddec31140baff4ff5bb1bc209337657b5df7c4f67e4443d4f894f24ba626ceb) | 1,003,674 | 731,564 |
| Merge that change with a second deposit | Software key | [648c6ba3…](https://preprod.cardanoscan.io/transaction/648c6ba3be7b1db8324797fbcd6b3f69f3f8cd2fe12e7ece3f72e9ce0e31d28e) | 1,013,850 | 724,868 + 4,023 |

Amounts in lovelace.

**The Touch ID spend.** That wallet is bound to the throwaway passkey from the earlier test (`gen/real_assertion.json`). A local page asked Chrome for an assertion over the transaction's intent, `b0453a25…a275`, and Touch ID approved it. Its flags (0x1d) show user presence, user verification and a synced passkey. Chrome added its `other_keys_can_be_added_here` member to clientDataJSON; the limited verification reads only the prefix, so that passes. The fee is part of what the passkey approves, so it was fixed before signing: sized for a 320-byte clientDataJSON, it came to 3,476 lovelace over the minimum for the 243 bytes Chrome sent, with an execution budget about 16% over what was used. The page is [passkey-sign.html](https://github.com/cardanochest/post-quantum-cardano/blob/main/preprod/passkey-sign.html).

Where the software-key payment's fee went:

| Part | Lovelace |
|---|---|
| Size: 155,381 + 44 × 782 bytes | 189,789 |
| Execution, at the declared budget (3.5% over what it used) | 756,900 |
| Reference script: 15 × 3,799 bytes | 56,985 |
| **Total** | **1,003,674** |

With a secp256r1 builtin, the P-256 part (0.724 ADA) would cost about what the secp256k1 builtin does (~0.003 ADA), the script would lose most of its size, and a spend would come to roughly 0.25 ADA. Just as important, it would free the 52% of a transaction's memory that one passkey check takes now, so a wallet spend could sit next to other scripts, such as a DEX swap.

Wallet scripts: the Touch ID passkey's `f80719a2323f1608a4a5d01f5990edd8d6de54a5f3a99b23f3bb4fae`, the software key's `f8688ee735e8384f381efaa842a967ab289173483b99cf89edc215c9`. The harness and a full record of the run are in [post-quantum-cardano/preprod](https://github.com/cardanochest/post-quantum-cardano/tree/main/preprod).

## Notes for a wallet

- **Computing the challenge:** [cardano-falcon-wallet](https://github.com/cardanochest/cardano-falcon-wallet)'s `offchain/pdata.py` encodes Plutus Data exactly as `serialiseData` does and reproduces this wallet's challenges byte for byte, with this repository's domain tag.
- **Reference script per wallet:** the script embeds the passkey, so each wallet deploys its own reference script once (a refundable deposit, roughly 17 ADA for 3.7 KB) or includes the script in every spend.
- **Relying party:** the passkey is scoped to one RP ID by the browser, and the validator doesn't check the RP ID hash or the origin. Use a dedicated RP ID for the wallet.
- **Browsers:** the check needs clientDataJSON in the limited-verification order. Safari's order was changed to match it in WebKit bug 278347 (filed August 2024), so older Safari versions, and native apps that build clientDataJSON themselves, may produce assertions this validator rejects. A wallet that must support them would locate the challenge by index instead.
- **Budget before signing:** the execution budget is part of the fee, and the fee is part of what the passkey approves, so a wallet fixes both before asking for approval and leaves room for the check's variation: 3.29B to 3.43B CPU across the preprod spends and dry runs.
- **Not post-quantum:** P-256 falls to a quantum computer like Ed25519 does. For that, see [cardano-pq-vault](https://github.com/cardanochest/cardano-pq-vault).

## Tests

`aiken check` runs 83 tests.

- **Real passkey (3):** a throwaway passkey created with Touch ID in Chrome 158 on macOS approved the test payment (`gen/real_assertion.json`). The validator accepts it, and rejects it once the payment changes or for another wallet. Its flags show a synced passkey (user present, user verified, backup eligible, backed up), and its s is high, which the validator accepts as WebAuthn requires.
- **Wallet (17):**
  - Accepted: a payment with change back to the same address, and three deposits merged with one passkey check.
  - Rejected: a changed amount, a redirected payment, an extra output, an added input, another passkey's valid approval, a validly signed approval without user verification, a validly signed registration ceremony (`webauthn.create`), validly signed but reordered clientDataJSON, tampered signatures and clientDataJSON, and wrong hints.
  - Fails: a first wallet input with `Delegate`, delegation to another script's input, and a missing own input.
- **P-256 (60):** the 48 conformance cases of plutus-secp256r1 (valid low-s and high-s, tampered s, r, hash and key, s = 0, s = n), plus a wrong s⁻¹ and a wrong G + Q for each key.
- **base64url (3):** against Python's encoder.

The other test assertions are built the way a browser and authenticator build them (authenticatorData with the RP ID hash, flags and counter; browser-ordered clientDataJSON; DER signature converted to r ‖ s), using PyCA `cryptography` with deterministic ECDSA.

## Limits

- **One real device.** Touch ID in Chrome on macOS has been checked, on preprod too. Safari, iOS, Android and security keys haven't. It hasn't run on mainnet.
- **What the signature doesn't cover.** The wallet signs input references and outputs only. Until a spend is confirmed, anyone who sees it can rebuild it under another transaction id, with their own collateral, another validity interval or added metadata, and the script still accepts it. This was shown on preprod for the SLH-DSA wallet, which signs the same message shape, and for cardano-pq-vault. The funds still go only where the outputs say. But:
  - the transaction id isn't fixed until the spend is confirmed;
  - a signed spend doesn't expire;
  - metadata isn't covered;
  - a transaction built on an unconfirmed parent must be signed again if the parent lands under another id.

  The [SLH-DSA wallet's v2](https://github.com/cardanochest/cardano-slh-dsa-wallet#what-the-signature-doesnt-cover) also signs the fee and validity range, which makes the signer's expiry binding. The transaction id stays open.
- **Not audited.** The point formulas are the standard incomplete ones: an intermediate sum that hits a doubling or infinity is negligibly unlikely for honest inputs.

## Reproduce

Aiken v1.1.21 (fetches stdlib v3.1.0 on first build):

```
aiken check
```
```
aiken build
```

Judge measurements, with `uplc-judge` from https://github.com/Ryun1/improve.blue (`challenges/plutus-slh-dsa/judge`). The wallet's cases pass the passkey parameter first, then the ScriptContext:

```
uplc-judge import measure/wallet_spend.json --out wallet.flat.hex
```
```
uplc-judge eval --program wallet.flat.hex --cases measure/cases.json
```
```
uplc-judge import measure/p256/p256_entry.json --out p256.flat.hex
```
```
uplc-judge eval --program p256.flat.hex --cases measure/p256/cases.json
```

Regenerate the test vectors (Python 3 with `cryptography`):

```
python3 gen/vectors.py keys
```
```
aiken check -m "wallet.{show_intents}" > intents.txt
```
```
python3 gen/vectors.py sign intents.txt
```
```
python3 gen/p256_cases.py gen/p256_vectors.json
```
```
python3 gen/real_assertion.py
```

## Layout

- `validators/wallet.ak`: the validator and its tests.
- `lib/webauthn.ak`: the assertion check and base64url.
- `lib/p256.ak`: P-256 ECDSA with inversion hints. `lib/p256_entry.ak` exposes it for the judge.
- `lib/passkey_wallet.ak`: the signed challenge.
- `lib/wallet_vectors.ak`, `lib/p256_conformance.ak`: generated test data and tests.
- `lib/real_passkey.ak`: the real Touch ID assertion, generated from `gen/real_assertion.json`.
- `gen/`: the generators and the P-256 vectors from plutus-secp256r1.
- `measure/`: judge inputs and results for the wallet and for P-256 alone.

## Credits and sources

- **W3C Web Authentication,** including the limited verification algorithm for clientDataJSON: https://w3c.github.io/webauthn/#clientdatajson-verification
- **EIP-7951** (Carl Beekhuizen, Ulaş Erdoğan, Doğan Alpaslan): the P-256 verification rules.
- **Prior art on other chains:** passkey smart accounts on Ethereum (ERC-4337, including Base's `webauthn-sol` and Daimo's `p256-verifier`), Stellar's native secp256r1 verification (Protocol 21) and Solana's SIMD-0075 precompile.
- **CertiK,** "Security Considerations for Passkey-Based Web3 Wallets", on binding the challenge to the transaction.
- **HarmonicLabs/winternitz-vault:** the first Winternitz vault on Cardano. It signs the serialised inputs and outputs instead of the transaction id, the approach this repository also takes: https://github.com/HarmonicLabs/winternitz-vault
- **Signed intents and domain separation:** the Cardano Developer Portal's guidance on signature domain separation.
- **Aiken** and **aiken-lang/stdlib** (v3.1.0); **PyCA cryptography** for the test assertions.
- **Ryun1 / improve.blue:** the `uplc-judge` and its pinned cost model.
- **IntersectMBO** cardano-node and cardano-cli, **IOG**'s Mithril (which bootstrapped the preprod node) and **Koios** (an independent check that the preprod transactions landed with valid scripts).
- **This repository:** cardanochest (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
