# cardano-passkey-wallet

**Current version: [v4, gated on the quantum canary, with a post-quantum recovery key](#v4-gated-on-the-quantum-canary-with-a-post-quantum-recovery-key)** (domain tag `BIKES/passkey-wallet/v4`). It ran on preprod on 11 December 2026. v1, v2 and v3 below are unchanged.

A Cardano script wallet controlled by a passkey (WebAuthn, P-256): spend with Face ID, Touch ID, Windows Hello or a security key instead of a seed phrase. It runs in Plutus V3 today, with no secp256r1 builtin. It's the working counterpart of the [plutus-secp256r1](https://github.com/cardanobikes/plutus-secp256r1) builtin proposal.

**Cost:** 0.365 ADA to execute a spend (1.65B CPU and 4.26M memory, 16% and 26% of a transaction's limits), measured with a full ScriptContext on improve.blue's `uplc-judge` and its pinned PV11 cost model. The P-256 check uses half-size scalars (below); the first version cost 0.732 ADA. **Checked with a real passkey:** Touch ID in Chrome on macOS approved the test payment, and the validator accepts it (0.373 ADA). On Cardano's preprod testnet a whole spend costs 0.63 ADA in fees (1.00 with the first version), and a spend approved with Touch ID went through as well (below). With a secp256r1 builtin, execution would drop to roughly 0.01 ADA.

**v2** makes the same passkey the wallet's stake credential and DRep credential too, and the challenge also covers the fee and the validity range. On preprod it registered, delegated, withdrew, voted and deregistered, in three transactions of 0.66–0.69 ADA ([below](#v2-one-passkey-for-spending-stake-and-drep)).

**v4** puts the passkey path behind the BIKES quantum canary. It also adds a hash-based WOTS+C recovery key, so the wallet keeps a post-quantum way out once P-256 can no longer be trusted. On preprod a passkey payment cost 0.714 ADA in fees and a recovery sweep 0.474 ([below](#v4-gated-on-the-quantum-canary-with-a-post-quantum-recovery-key)).

Not audited. The passkeys in this repository are test keys.

## How it works

| | |
|---|---|
| Script | `validator wallet(passkey)`, parameterized by the passkey's 64-byte public key (x ‖ y). Each wallet is its own script |
| Address | The wallet script as payment credential, with any stake credential, so funds stay stakeable |
| Datum | None needed |
| Redeemer | `Authorize(assertion)` on the wallet's first input in the transaction, `Delegate` on any other. The assertion carries the signature's hints for the half-size check |
| Challenge | `blake2b_256("cardanochest/passkey-wallet/v1" ‖ cbor(input references) ‖ cbor(outputs))` |

The wallet's dApp asks the passkey to sign that 32-byte challenge with the standard WebAuthn `navigator.credentials.get` call. The validator then checks the assertion:

1. **The challenge is this transaction.** clientDataJSON must start with `{"type":"webauthn.get","challenge":"<base64url(challenge)>"`. This is WebAuthn's limited verification algorithm, which fixes the type and challenge as the first members, so no JSON parser is needed. The challenge covers every input (unique and spent once, so an approval can't be replayed) and every output (so nobody can redirect the funds). It can't be the transaction id, because the body commits to the redeemer through `script_data_hash`.
2. **The user was present and verified.** Flag bits 0 (UP) and 2 (UV) of authenticatorData must be set.
3. **The signature is the passkey's.** P-256 ECDSA over `authenticatorData ‖ SHA-256(clientDataJSON)`, following EIP-7951's checks; any s is accepted, since authenticators don't normalize it.

**Half-size verification.** The check follows Antipa, Brown, Gallant, Lambert, Struik and Vanstone, "Accelerated verification of ECDSA signatures" (SAC 2005). It doesn't compute u1·G + u2·Q with 256-bit scalars. Instead, the wallet supplies the point R itself and a short pair (v1, v2) with v1 ≡ v2·u2 (mod n), both under 2¹²⁸, from the extended Euclidean algorithm on n and u2 stopped halfway. With t = v2·u1 mod n written as t0 + t1·2¹²⁸, the script checks

    t0·G + t1·G′ + v1·Q − v2·R = O,    G′ = 2¹²⁸·G (a constant)

That's a four-point multiplication with 128-bit scalars: half the doublings. v2 is nonzero and below the prime n, so this holds exactly when R = u1·G + u2·Q, and R's x coordinate must equal r mod n. A wallet computes all of these hints off chain (`gen/p256_half.py`); a wrong hint makes the check fail, never pass.

**One passkey check per transaction.** Only the wallet's first input (in the ledger's input order) carries the assertion. The wallet's other inputs check that an earlier input from the same script exists and pass: the ledger runs every script input's validator, so the transaction is only valid if that first one verified. Merging three deposits costs 0.365 + 2 × 0.004 ADA.

**Inversions as hints.** Aiken v1.1.21 has no `expModInteger`, so the assertion also carries s⁻¹ mod n, checked with one multiplication (`s · w ≡ 1`). The table of the 15 sums of the four points is built in affine form, with its inversions batched into three more hints. The first version (`lib/p256.ak`, kept for comparison) used the same idea with full-size scalars:

| P-256 verification alone (48 cases from plutus-secp256r1, all correct) | Execution fee | CPU | Memory |
|---|---|---|---|
| Hand-written UPLC with `expModInteger` (plutus-secp256r1) | 0.744 ADA | 3.20B | 8.89M |
| Plain Aiken, square-and-multiply inversions (plutus-secp256r1) | 0.918 ADA | 4.06B | 10.84M |
| Plain Aiken with inversion hints (this repo's first version, `lib/p256.ak`) | 0.724 ADA | 3.25B | 8.49M |
| **Half-size scalars with hints (this repo, `lib/p256h.ak`; its own 50 cases, below)** | **0.353 ADA** | 1.57B | 4.17M |
| `verifyEcdsaSecp256k1Signature` builtin, for scale | 0.003 ADA | 43.3M | 1,710 |

## Measured (judge, pinned PV11 cost model)

| Case | Result | CPU | Memory | Execution fee |
|---|---|---|---|---|
| Pay 10 ADA, change back to the wallet | Accepted | 1.65B | 4.26M | 364,733 lovelace |
| Merge 3 deposits: first input | Accepted | 1.65B | 4.27M | 364,873 lovelace |
| Merge 3 deposits: each other input | Accepted | 19.5M | 45,315 | 4,022 lovelace |
| Tampered signature | Rejected | — | — | — |
| Pay, approved with a real passkey (Touch ID, Chrome 158 on macOS) | Accepted | 1.69B | 4.35M | 372,939 lovelace |

The script is 3,429 bytes. With the first verifier the same cases cost 732,072, 728,664, 4,022 and 738,665 lovelace, and the script was 3,726 bytes.

P-256 alone (`measure/p256h/`): the 6 conformance keys' valid and tampered signatures plus 20 fresh ones, all 50 correct. The 32 valid ones cost 346,876 to 357,467 lovelace, 353,419 on average (1.57B CPU, 4.17M memory). The script is 2,354 bytes.

## On preprod

The wallet made real spends on Cardano's preprod testnet on 9 December 2026. The half-size version made two, with a software P-256 key that builds WebAuthn assertions the way a browser does. The first version made three: one approved with a real passkey, two with the software key. Each transaction was built with cardano-cli. Its intent was read back from the transaction body and signed, and the finished transaction went through the ledger's own script evaluator before it was submitted. [Koios](https://preprod.koios.rest) reports every script as valid.

| Spend | Approved by | Transaction | Fee | Execution used |
|---|---|---|---|---|
| **Half-size:** pay 10 tADA, change back to the same address | Software key | [b9102b56…](https://preprod.cardanoscan.io/transaction/b9102b563d88af3d0d5330ab1ac3c80db4c94f071dac01898bc1f30fb3fe624c) | **629,449** | 366,875 (1.66B CPU, 4.29M memory) |
| **Half-size:** merge that change with a second deposit | Software key | [b9abfe13…](https://preprod.cardanoscan.io/transaction/b9abfe137eb587e62953deae08d17c15918f94017143a03bd3e02dd3c0f017ba) | **630,630** | 361,796 + 4,023 |
| First version: pay 10 tADA, change back to the same address | **Touch ID, Chrome on macOS** | [e17c221d…](https://preprod.cardanoscan.io/transaction/e17c221d5b30423bf7e3312183f0afa21e04da4a4b3dbfaddc80567eb2143060) | 1,107,070 | 732,839 |
| First version: pay 10 tADA | Software key | [7ddec311…](https://preprod.cardanoscan.io/transaction/7ddec31140baff4ff5bb1bc209337657b5df7c4f67e4443d4f894f24ba626ceb) | 1,003,674 | 731,564 |
| First version: merge | Software key | [648c6ba3…](https://preprod.cardanoscan.io/transaction/648c6ba3be7b1db8324797fbcd6b3f69f3f8cd2fe12e7ece3f72e9ce0e31d28e) | 1,013,850 | 724,868 + 4,023 |

Amounts in lovelace.

**The Touch ID spend.** That wallet is bound to the throwaway passkey from the earlier test (`gen/real_assertion.json`). A local page asked Chrome for an assertion over the transaction's intent, `b0453a25…a275`, and Touch ID approved it. Its flags (0x1d) show user presence, user verification and a synced passkey. Chrome added its `other_keys_can_be_added_here` member to clientDataJSON; the limited verification reads only the prefix, so that passes. The fee is part of what the passkey approves, so it was fixed before signing: sized for a 320-byte clientDataJSON, it came to 3,476 lovelace over the minimum for the 243 bytes Chrome sent, with an execution budget about 16% over what was used. The page is [passkey-sign.html](https://github.com/cardanobikes/post-quantum-cardano/blob/main/preprod/passkey-sign.html).

Where the half-size payment's fee went:

| Part | Lovelace |
|---|---|
| Size: 155,381 + 44 × 923 bytes | 195,993 |
| Execution, at the declared budget (3.3% over what it used) | 379,100 |
| Reference script: 15 × 3,504 bytes | 52,560 |
| Over the minimum (the fee was set with a placeholder assertion, before signing) | 1,796 |
| **Total** | **629,449** |

The first version's payment came to 1,003,674: size 189,789 (782 bytes), execution 756,900, reference script 56,985 (3,799 bytes).

With a secp256r1 builtin, the P-256 part (0.353 ADA) would cost about what the secp256k1 builtin does (~0.003 ADA), the script would lose most of its size, and a spend would come to roughly 0.25 ADA. Just as important, it would free the 26% of a transaction's memory that one passkey check takes now (52% with the first version), so a wallet spend could sit next to other scripts, such as a DEX swap.

Wallet scripts: the half-size version with the software key, `772386dd8002e9f8621fa4c873a54f72c98f3129828e9f0093720e6f`; the first version's, the Touch ID passkey's `f80719a2323f1608a4a5d01f5990edd8d6de54a5f3a99b23f3bb4fae` and the software key's `f8688ee735e8384f381efaa842a967ab289173483b99cf89edc215c9`. The script embeds the passkey and the verifier, so the half-size version is a new address for the same key. The harness and a full record of the run are in [post-quantum-cardano/preprod](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod).

## v2: one passkey for spending, stake and DRep

`validators/wallet_v2.ak` carries the same logic as [cardano-slh-dsa-wallet's v2](https://github.com/cardanobikes/cardano-slh-dsa-wallet#v2-one-post-quantum-key-for-spending-stake-and-drep), around the passkey check:

- **One script for every credential.** The script hash is the wallet's payment, stake and DRep credential. A single `else` handler runs for spending, withdrawals, certificates and votes, and refuses minting and proposing.
- **The challenge** the passkey approves:

  `blake2b_256("cardanochest/passkey-wallet/v2" ‖ serialiseData([input refs, outputs, fee, mint, certificates, withdrawals, validity range, votes, proposals, treasury donation]))`

  It's built from the raw ScriptContext with builtins (`lib/passkey_wallet_v2.ak`), so the signed bytes are exactly the ledger's TxInfo fields.
- **One passkey check per transaction.**
  - If the transaction spends from the wallet, the wallet's first input checks the passkey.
  - Otherwise the first entry in the transaction's redeemers whose credential is the wallet's checks it.
  - Every other run carries `Delegate` and defers, for 18.8–35.1M CPU.
- **Budget before approval.** The fee was already part of what v1's passkey approved; v2 also signs it explicitly. The check took 1.66–1.73B CPU and 4.32–4.48M memory over 30 assertions on the ledger, so a wallet declares 1.78B and 4.6M.

### v2 on preprod

On 9 December 2026, with the software P-256 key, three transactions did the whole cycle. Fees and deposits were paid by a separate funding key, except in the last transaction, which the wallet paid itself. [Koios](https://preprod.koios.rest) reports every script as valid.

| Transaction | Run that checks the passkey | Block | Fee | Execution used |
|---|---|---|---|---|
| Register the stake credential, delegate to a pool, register as a DRep, delegate the wallet's votes to it | Certificate 0 | 5,511,017 | 691,433 | 1.72B CPU, 4.41M memory (378,378); three certificates defer (8,456 each) |
| Withdraw 0 and vote Abstain on an InfoAction as the DRep | Withdrawal | 5,511,018 | 663,694 | 1.71B, 4.42M (378,089); the vote defers (7,566) |
| Spend 100 tADA, retire the DRep, deregister (502 tADA of deposits back) | Wallet input | 5,511,019 | 673,955 | 1.71B, 4.40M (377,120); two certificates defer (4,656 each) |

Amounts in lovelace.

Transactions:
- Certificates: [cd0df666…](https://preprod.cardanoscan.io/transaction/cd0df666cb5cf662a1c22b45c21dc21e1ff92b1e8347b5f9c8f375bd80b71f8c)
- Withdraw and vote: [ed2efd14…](https://preprod.cardanoscan.io/transaction/ed2efd14c3a8aa482fc521dee78606db90ffd826ec0ff3e893a2c79bde23e942)
- Spend and deregister: [e4b35e55…](https://preprod.cardanoscan.io/transaction/e4b35e5525cc2b187c6ff20ff79d075c8ae32a69c1fd785599ddad6496b763db)
- Setup (reference script, 100 tADA to the wallet): [19bbfd7f…](https://preprod.cardanoscan.io/transaction/19bbfd7fc598cc9a41d2abe13afddcc4af77aa81fe67b1d86e512470bcfceef2)

Koios records the vote (DRep `drep1ydwskamu506kuugr9uvj6xqczw80dh4cuwrem7n777dv57s9l350t`, Abstain). Afterwards the node shows neither the stake address nor the DRep. The online evaluator's costs matched the offline ones exactly. The v2 script with the software key is `5d0b777ca3f56e71032f192d1818138ef6deb8e3879dfa7ef79aca7a` (3,823 bytes). The harness is `preprod/cw2.py` in [post-quantum-cardano](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod) (`live-compact passkey2`).

A Touch ID approval of a v2 spend hasn't been run; the challenge is the same 32 bytes, so it goes through the same `passkey-sign.html` page.

### v2 tests

`gen/make_vectors_v2.py` builds the same 28 cases as the SLH-DSA wallet's v2, with two fresh P-256 keys and assertions built the way a browser builds them, and a Python model of the validator. The judge agrees on all 28 (`measure/v2/`).
- Accepted: a payment, both certificate transactions (the first certificate checks, the second defers), a withdrawal, a vote, a spend that deregisters (the spend checks, the certificates defer, with or without an approval), and another script's spend and withdrawal in the same transaction.
- Rejected: a tampered signature, another passkey, a v1 approval, a changed fee, validity range, withdrawal, donation, pool or vote, a check without an approval, minting and proposing.
- A run that checks costs 1.69–1.74B CPU and 4.35–4.47M memory (0.373–0.382 ADA). The script is 3,749 bytes without the key.

## v3: the BIKES wallet

v3 is v2 with the BIKES domain tag, `BIKES/passkey-wallet/v3`. The logic, the costs and the rules are v2's; the script hash is new, and a v2 signature doesn't verify under v3 (test case `pay-v2-signature`). v1 and v2 stay as they are, so their preprod wallets and test vectors still check.

- **Signed message:** `blake2b_256("BIKES/passkey-wallet/v3" ‖ serialiseData([input refs, outputs, fee, mint, certificates, withdrawals, validity range, votes, proposals, treasury donation]))`
- **Script:** `validators/wallet_v3.ak` with `lib/passkey_wallet_v3.ak` (`wallet_v3.wallet_v3.else` in `plutus.json`). v1 and v2 compile to the same bytes as before.
- **Tests:** `gen/make_vectors_v3.py` writes `measure/v3/`: v2's cases plus `pay-v2-signature`, 29 in all. The judge agrees with the model on every one. A payment's checking run: 1.70B CPU, 4.37M memory, 0.374 ADA.

### v3 on preprod (10 December 2026)

The same cycle as v2, with a new key. [Koios](https://preprod.koios.rest) reports every script as valid.

| Transaction | Run that checks | Block | Fee | Execution used |
|---|---|---|---|---|
| Register the stake credential, delegate to a pool, register as a DRep, delegate the wallet's votes to it | Certificate 0 | 5,513,455 | 691,152 | 1.73B CPU, 4.45M memory (381,910); 3 runs defer (8,456) |
| Withdraw 0 and vote Abstain on an InfoAction as the DRep | Withdrawal | 5,513,458 | 663,413 | 1.70B CPU, 4.40M memory (376,848); 1 run defers (7,566) |
| Spend 100 tADA, retire the DRep, deregister (502 tADA of deposits back) | Wallet input | 5,513,463 | 673,850 | 1.71B CPU, 4.41M memory (377,173); 2 runs defer (4,656) |

Amounts in lovelace.

Transactions:
- Setup (reference script, 100 tADA to the wallet; funding key): [f6e9f3f9…](https://preprod.cardanoscan.io/transaction/f6e9f3f9e6568cbf5db1baaf3de45ed80a1c75e801ab5be4b8ead7da7f112a77)
- Certificates: [5d9da91e…](https://preprod.cardanoscan.io/transaction/5d9da91e932b9721d5495cdb8edd35324cfd6c909bcf2462290076567156a191)
- Withdraw and vote: [8d1ec53d…](https://preprod.cardanoscan.io/transaction/8d1ec53d4a33a8ccc3d5c3b79ce90559da811d9138a4d6088a52d470aa677544)
- Spend and deregister: [f0dea190…](https://preprod.cardanoscan.io/transaction/f0dea190cb89ed042fc76ed4f2db1943d7fcc74e34d62c940b5641bb5caf1e89)

The v3 script is `ba59c8f5131b15557319ec6fde5661e381e78a79da045d01ddc32996` (3,816 bytes with its key). Wallet address `addr_test1xza9nj84zvd324tnr8kxlhjkv83creu208dqghgpmhpjn946t8y02ycmz42hxx0vdl09vc0rs8nc57w6q3wsrhwr9xtqd56sjn`, stake address `stake_test17za9nj84zvd324tnr8kxlhjkv83creu208dqghgpmhpjn9s7q3d8f`. The harness is [post-quantum-cardano/preprod](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod) (`cw3.py live-compact passkey3`).

This run used a software P-256 key; a Touch ID passkey works the same way (cw2.py's `touchid2-*` steps, with the v3 script).

Rebuild and check v3 (export `wallet_v3.wallet_v3.else` from `plutus.json` as `measure/v3/wallet_v3.json`):

```
python3 gen/make_vectors_v3.py
```
```
uplc-judge import measure/v3/wallet_v3.json --out wallet_v3.flat.hex
```
```
uplc-judge eval --program wallet_v3.flat.hex --cases measure/v3/cases.json
```

## v4: gated on the quantum canary, with a post-quantum recovery key

P-256 falls to the same quantum attack as Cardano's own Ed25519 keys. v4 makes the passkey path depend on the BIKES quantum canary ([cardano-quantum-canary](https://github.com/cardanobikes/cardano-quantum-canary)). It also adds a hash-based WOTS+C recovery key, so the wallet still has a way out once the passkey path closes.

- **Parameters:** `wallet_v4(passkey, canary, recovery)`.
  - `passkey`: the 64-byte P-256 key.
  - `canary`: the canary's token policy.
  - `recovery`: a 48-byte WOTS+C public key (RFC 8554 framing, SHA-256, w = 16, 64 chains, no checksum, digit sum 640). The verifier is `lib/wotsc.ak`, from [aiken-wots-c](https://github.com/cardanobikes/aiken-wots-c) via cardano-pq-vault.
- **Signed message:** v3's fields under the tag `BIKES/passkey-wallet/v4`. A v3 approval is refused.
- **`Authorize(assertion)`** (constructor 0): v3's passkey check. It also needs a reference input holding exactly one canary token (empty name).
  - Claiming the canary burns the token. Once someone shows they can break secp256k1, the passkey path closes for every v4 wallet at once.
- **`Recover(signature)`** (constructor 2): a 2,080-byte WOTS+C signature over the same message. It works with or without the canary.
  - No output may pay to the wallet's payment credential. Recovery empties the wallet, so the one-time key is never needed again.
  - Use it once: sweep every UTxO, and deregister the stake and DRep credentials, in one transaction to a fresh wallet. A second signature from the same key would let others forge.
- **`Delegate`** (constructor 1): every other run of the script in the transaction defers to the checking run, as in v2 and v3. `Delegate` on the checking run fails.
- **Script:** `validators/wallet_v4.ak`, `lib/passkey_wallet_v4.ak` and `lib/wotsc.ak`.
  - 5,154 bytes unapplied (v3: 3,745).
  - v1, v2 and v3 compile to the same bytes as before.

### v4 tests

`gen/make_vectors_v4.py` writes `measure/v4/`: 23 cases, with two fresh P-256 test keys and two deterministic WOTS+C test keys. The judge agrees with the model on all 23 (`measure/v4/result.json`).

- **Accepted:**
  - a passkey payment with the canary;
  - a recovery sweep of two wallet inputs with deregistration, with and without the canary;
  - a recovery withdrawal;
  - a passkey withdrawal;
  - the deferring runs.
- **Refused:**
  - the passkey without the canary;
  - a fake canary (quantity 2, other policy, other name);
  - a tampered or other-key assertion;
  - a v3 assertion;
  - `Delegate` on the checking run;
  - a recovery signature on a transaction that pays back to the wallet;
  - a tampered, short, other-key or other-transaction recovery signature;
  - minting.

| Checking run | CPU | Memory | ADA |
|---|---|---|---|
| Passkey payment (with canary) | 1.67B | 4.25M | 0.366 |
| Recovery sweep | 471M | 1.12M | 0.099 |
| Recovery withdrawal | 440M | 1.12M | 0.096 |
| Deferring run | 29M | 78K | 0.007 |

### v4 on preprod (11 December 2026)

- **Parameters:** a software P-256 test key, the real canary v2 (policy `742cfbac…`, unclaimed) and a fresh WOTS+C key.
- **Script:** `a15aa8f267fbae1b872c859c00de343571000edd9f2efcff9163268c` (5,313 bytes applied).

| Step | Transaction | Fee |
|---|---|---|
| Setup: reference script, 100 tADA to the wallet | `cea687718b57ddfb0a2e64e1b5967d06f10b295a69921b76f5986f871f46b5f3` | |
| Passkey payment of 10 tADA, canary as reference input | `57bd189e9061082ff0dcf25e96aa390345e64bc1a00188c81bb96b93ef58e4ca` | 0.714 ADA (1.70B / 4.30M used) |
| Recovery sweep of the change to a key address, no canary | `0105ac8c20402385229df612f6d53b5c2606c5f890c32771773b09e8ef91bf72` | 0.474 ADA (430M / 1.10M used) |

- **Fees** follow the declared budgets (2B / 5M and 600M / 1.4M), not the units used.
- **Refusal:** the node's evaluator refused a passkey payment without the canary reference input (script failure); the same payment with the canary evaluated.
- **Harness:** [post-quantum-cardano/preprod](https://github.com/cardanobikes/post-quantum-cardano/tree/main/preprod) `pk4run.py`; record `2026-12-11-pk4.json`.

Rebuild and check v4 (export `wallet_v4.wallet_v4.else` from `plutus.json` as `measure/v4/wallet_v4.json`):

```
python3 gen/make_vectors_v4.py
```
```
uplc-judge import measure/v4/wallet_v4.json --out wallet_v4.flat.hex
```
```
uplc-judge eval --program wallet_v4.flat.hex --cases measure/v4/cases.json
```

## Notes for a wallet

- **Computing the challenge:** [cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet)'s `offchain/pdata.py` encodes Plutus Data exactly as `serialiseData` does and reproduces this wallet's challenges byte for byte, with this repository's domain tag.
- **Reference script per wallet:** the script embeds the passkey, so each wallet deploys its own reference script once (a refundable deposit, roughly 16 ADA for v1–v3's 3.5 KB, about 24 ADA for v4's 5.3 KB) or includes the script in every spend.
- **Relying party:** the passkey is scoped to one RP ID by the browser, and the validator doesn't check the RP ID hash or the origin. Use a dedicated RP ID for the wallet.
- **Browsers:** the check needs clientDataJSON in the limited-verification order. Safari's order was changed to match it in WebKit bug 278347 (filed August 2024), so older Safari versions, and native apps that build clientDataJSON themselves, may produce assertions this validator rejects. A wallet that must support them would locate the challenge by index instead.
- **Budget before signing:** the execution budget is part of the fee, and the fee is part of what the passkey approves, so a wallet fixes both before asking for approval and leaves room for the check's variation: 1.63B to 1.69B CPU across the preprod spends, dry runs and judge cases (3.29B to 3.43B with the first version).
- **Not post-quantum:** P-256 falls to a quantum computer like Ed25519 does. For that, see [cardano-pq-vault](https://github.com/cardanobikes/cardano-pq-vault).

## Tests

`aiken check` runs 179 tests.

- **Real passkey (3):** a throwaway passkey created with Touch ID in Chrome 158 on macOS approved the test payment (`gen/real_assertion.json`). The validator accepts it, and rejects it once the payment changes or for another wallet. Its flags show a synced passkey (user present, user verified, backup eligible, backed up), and its s is high, which the validator accepts as WebAuthn requires.
- **Wallet (17):**
  - Accepted: a payment with change back to the same address, and three deposits merged with one passkey check.
  - Rejected: a changed amount, a redirected payment, an extra output, an added input, another passkey's valid approval, a validly signed approval without user verification, a validly signed registration ceremony (`webauthn.create`), validly signed but reordered clientDataJSON, tampered signatures and clientDataJSON, and wrong hints.
  - Fails: a first wallet input with `Delegate`, delegation to another script's input, and a missing own input.
- **P-256, half-size (96):** the 48 conformance cases of plutus-secp256r1 (valid low-s and high-s, tampered s, r, hash and key, s = 0, s = n), each with the hints a wallet would compute, plus 8 kinds of wrong hint for each key (s⁻¹, R, its sign, v1, v2, and each batched inversion).
- **P-256, first version (60):** the same 48 cases, plus a wrong s⁻¹ and a wrong G + Q for each key.
- **base64url (3):** against Python's encoder.

The other test assertions are built the way a browser and authenticator build them (authenticatorData with the RP ID hash, flags and counter; browser-ordered clientDataJSON; DER signature converted to r ‖ s), using PyCA `cryptography` with deterministic ECDSA.

## Limits

- **One real device.** Touch ID in Chrome on macOS has been checked, on preprod too. Safari, iOS, Android and security keys haven't. It hasn't run on mainnet.
- **What the signature doesn't cover (v1).** The v1 wallet signs input references and outputs only. Until a spend is confirmed, anyone who sees it can rebuild it under another transaction id, with their own collateral, another validity interval or added metadata, and the script still accepts it. This was shown on preprod for the SLH-DSA wallet, which signs the same message shape, and for cardano-pq-vault. The funds still go only where the outputs say. But:
  - the transaction id isn't fixed until the spend is confirmed;
  - a signed spend doesn't expire;
  - metadata isn't covered;
  - a transaction built on an unconfirmed parent must be signed again if the parent lands under another id.

  v2 (above) also signs the fee and validity range, which makes the signer's expiry binding; the SLH-DSA wallet's v2, which signs the same fields, was re-wrapped on preprod to show it ([results](https://github.com/cardanobikes/cardano-slh-dsa-wallet#what-the-signature-doesnt-cover)). The transaction id stays open.
- **Recovery key (v4).** WOTS+C is a one-time signature: a second signature from the same key lets others forge. So recover once, sweeping every UTxO and deregistering the credentials in one transaction to a fresh wallet. If that transaction doesn't land, sign the same transaction again, not a different one. The script refuses outputs back to the wallet, but it can't stop the owner from signing twice.
- **The canary (v4)** only closes the passkey path if whoever breaks secp256k1 claims it; see [cardano-quantum-canary](https://github.com/cardanobikes/cardano-quantum-canary#limits). Its token must be passed as a reference input on every passkey spend.
- **Touch ID on v4.** v4 has run on preprod with a software P-256 key. Its WebAuthn check is the same one a Touch ID passkey passed with the first version on preprod. A Touch ID approval of a v2, v3 or v4 spend hasn't been run.
- **Governance (v2).** A passkey DRep protects that DRep's votes only as well as P-256 does, which a quantum computer breaks; delegators' own stake keys still decide where voting power points.
- **Not audited.** The point formulas are the standard incomplete ones: an intermediate sum that hits a doubling or infinity is negligibly unlikely for honest inputs, and the mixed addition rejects a doubling instead of mis-adding it.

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
uplc-judge import measure/p256h/p256h_entry.json --out p256h.flat.hex
```
```
uplc-judge eval --program p256h.flat.hex --cases measure/p256h/cases.json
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
python3 gen/p256_half.py
```
```
python3 gen/p256h_cases.py gen/p256_vectors.json
```
```
python3 gen/p256h_judge.py gen/p256_vectors.json
```
```
python3 gen/real_assertion.py
```

The wallet's judge inputs come from the ScriptContexts the tests trace. `gen/measure_cases.py` uses `offchain/pdata.py` from a [cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet) checkout next to this one:

```
aiken check -m "wallet.{show_contexts}" > contexts.txt
```
```
python3 gen/measure_cases.py contexts.txt
```

v2 (writes `measure/v2/`; export `wallet_v2.wallet_v2.else` from `plutus.json` as `measure/v2/wallet_v2.json`):

```
python3 gen/make_vectors_v2.py
```
```
uplc-judge import measure/v2/wallet_v2.json --out wallet_v2.flat.hex
```
```
uplc-judge eval --program wallet_v2.flat.hex --cases measure/v2/cases.json
```

## Layout

- `validators/wallet_v4.ak`, `lib/passkey_wallet_v4.ak`, `lib/wotsc.ak`, `gen/make_vectors_v4.py`, `gen/wotsc_ref.py`, `measure/v4/`: v4, canary-gated, with the WOTS+C recovery key.
- `validators/wallet_v3.ak`, `lib/passkey_wallet_v3.ak`, `gen/make_vectors_v3.py`, `measure/v3/`: v3, the BIKES wallet.
- `validators/wallet.ak`: the validator and its tests. `validators/wallet_v2.ak`: v2, with `lib/passkey_wallet_v2.ak` (the challenge and which run checks).
- `lib/webauthn.ak`: the assertion check and base64url.
- `lib/p256h.ak`: P-256 ECDSA with half-size scalars and hints, which the wallet uses. `lib/p256h_entry.ak` exposes it for the judge.
- `lib/p256.ak`: the first version, with full-size scalars and inversion hints. `lib/p256_entry.ak` exposes it for the judge.
- `lib/passkey_wallet.ak`: the signed challenge.
- `lib/wallet_vectors.ak`, `lib/p256h_conformance.ak`, `lib/p256_conformance.ak`: generated test data and tests.
- `lib/real_passkey.ak`: the real Touch ID assertion, generated from `gen/real_assertion.json`.
- `gen/`: the generators, the half-size model and hint calculator (`p256_half.py`), and the P-256 vectors from plutus-secp256r1.
- `measure/`: judge inputs and results for the wallet (`v2/` for v2), for the half-size P-256 check (`p256h/`) and for the first version (`p256/`).

## Credits and sources

- **W3C Web Authentication,** including the limited verification algorithm for clientDataJSON: https://w3c.github.io/webauthn/#clientdatajson-verification
- **EIP-7951** (Carl Beekhuizen, Ulaş Erdoğan, Doğan Alpaslan): the P-256 verification rules.
- **Adrian Antipa, Daniel Brown, Robert Gallant, Rob Lambert, René Struik and Scott Vanstone,** "Accelerated verification of ECDSA signatures", SAC 2005: the half-size verification.
- **Prior art on other chains:** passkey smart accounts on Ethereum (ERC-4337, including Base's `webauthn-sol` and Daimo's `p256-verifier`), Stellar's native secp256r1 verification (Protocol 21) and Solana's SIMD-0075 precompile.
- **CertiK,** "Security Considerations for Passkey-Based Web3 Wallets", on binding the challenge to the transaction.
- **HarmonicLabs/winternitz-vault:** the first Winternitz vault on Cardano. It signs the serialised inputs and outputs instead of the transaction id, the approach this repository also takes: https://github.com/HarmonicLabs/winternitz-vault
- **Signed intents and domain separation:** the Cardano Developer Portal's guidance on signature domain separation.
- **IntersectMBO** `plutus-ledger-api`: the Plutus V3 ScriptContext, certificate and voter encodings v2 reads.
- **WOTS+C** (v4's recovery key): Hülsing, Kudinov, Ronen and Yogev, "SPHINCS+C: Compressing SPHINCS+ With (Almost) No Cost", IEEE S&P 2023; LM-OTS framing from RFC 8554 (McGrew, Curcio, Fluhrer). The verifier comes from [aiken-wots-c](https://github.com/cardanobikes/aiken-wots-c) as used in [cardano-pq-vault](https://github.com/cardanobikes/cardano-pq-vault). `gen/wotsc_ref.py` is the Python reference written for the improve.blue #50 proposal.
- **Quantum canary:** [cardano-quantum-canary](https://github.com/cardanobikes/cardano-quantum-canary) and the prior work credited there.
- **Aiken** and **aiken-lang/stdlib** (v3.1.0); **PyCA cryptography** for the test assertions.
- **Ryun1 / improve.blue:** the `uplc-judge` and its pinned cost model.
- **IntersectMBO** cardano-node and cardano-cli, **IOG**'s Mithril (which bootstrapped the preprod node) and **Koios** (an independent check that the preprod transactions landed with valid scripts).
- **This repository:** cardanobikes (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
