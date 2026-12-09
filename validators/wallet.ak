//// A Cardano script wallet controlled by a passkey (WebAuthn, P-256), with no secp256r1 builtin.
////
//// The validator is parameterized by the passkey's public key (x || y), so each wallet is its own
//// script and its address can carry any stake credential: funds stay stakeable. To spend, the
//// passkey approves `passkey_wallet.intent(input references, outputs)` as its WebAuthn challenge.
//// Only the wallet's first input in a transaction carries the approval; the ledger runs every
//// input's script, so the wallet's other inputs defer to that one and the passkey is checked once.

use aiken/collection/list
use cardano/transaction.{OutputReference, Transaction}
use passkey_wallet.{intent}
use webauthn.{Assertion}
use aiken/builtin
use aiken/cbor
use aiken/primitive/bytearray
use cardano/address.{Address, from_script, from_verification_key, with_delegation_key}
use cardano/assets.{from_lovelace}
use cardano/script_context.{ScriptContext, Spending}
use cardano/transaction.{Input, NoDatum, Output, Spend} as tx
use real_passkey.{assertion_real, passkey_real}
use wallet_vectors.{
  assertion_consolidate, assertion_create, assertion_no_uv, assertion_other_passkey, assertion_pay,
  assertion_reordered, passkey_1,
}

pub type WalletRedeemer {
  /// On the wallet's first input in the transaction.
  Authorize(Assertion)
  /// On any other input from the same wallet.
  Delegate
}

validator wallet(passkey: ByteArray) {
  spend(
    _datum: Option<Data>,
    redeemer: WalletRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(own_input) = transaction.find_input(self.inputs, own_ref)
    let own_credential = own_input.output.address.payment_credential
    expect Some(first) =
      list.find(
        self.inputs,
        fn(i) { i.output.address.payment_credential == own_credential },
      )
    if first.output_reference == own_ref {
      expect Authorize(assertion) = redeemer
      let spent = list.map(self.inputs, fn(i) { i.output_reference })
      webauthn.verify(passkey, assertion, intent(spent, self.outputs))
    } else {
      // An earlier input from this wallet carries the approval, and its script must pass too.
      True
    }
  }

  else(_) {
    fail
  }
}

// ## Tests
//
// The passkeys and assertions in `wallet_vectors` are deterministic TEST values from
// gen/vectors.py: `show_intents` traces the messages, the generator signs them the way a browser
// and authenticator would, and the other tests check them.

const wallet_hash = #"abababababababababababababababababababababababababababab"

const stake_key = #"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"

const payee_key = #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

const thief_key = #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

fn ref_of(n: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    output_index: n,
  }
}

/// The wallet's address, staked with an ordinary stake key.
fn wallet_address() -> Address {
  with_delegation_key(from_script(wallet_hash), stake_key)
}

fn wallet_output(lovelace: Int) -> Output {
  Output {
    address: wallet_address(),
    value: from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

fn key_output(key: ByteArray, lovelace: Int) -> Output {
  Output {
    address: from_verification_key(key),
    value: from_lovelace(lovelace),
    datum: NoDatum,
    reference_script: None,
  }
}

fn wallet_input(n: Int, lovelace: Int) -> Input {
  Input { output_reference: ref_of(n), output: wallet_output(lovelace) }
}

fn tx_with(inputs: List<Input>, outputs: List<Output>) -> Transaction {
  Transaction {
    ..tx.placeholder,
    inputs: inputs,
    outputs: outputs,
    fee: 500_000,
    id: #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  }
}

/// The wallet holds 50 ADA, pays 10 ADA and keeps the change at the same address.
fn pay_outputs() -> List<Output> {
  [key_output(payee_key, 10_000_000), wallet_output(39_500_000)]
}

fn pay_tx() -> Transaction {
  tx_with([wallet_input(0, 50_000_000)], pay_outputs())
}

/// Three deposits merged into one UTxO with a single passkey approval.
fn consolidate_outputs() -> List<Output> {
  [wallet_output(89_500_000)]
}

fn consolidate_tx() -> Transaction {
  tx_with(
    [wallet_input(1, 20_000_000), wallet_input(2, 30_000_000), wallet_input(3, 40_000_000)],
    consolidate_outputs(),
  )
}

fn flip(bytes: ByteArray, i: Int) -> ByteArray {
  bytearray.concat(
    bytearray.take(bytes, i),
    builtin.cons_bytearray(255 - builtin.index_bytearray(bytes, i), bytearray.drop(bytes, i + 1)),
  )
}

test show_intents() {
  trace @"intent_pay": intent([ref_of(0)], pay_outputs())
  trace @"intent_consolidate": intent([ref_of(1), ref_of(2), ref_of(3)], consolidate_outputs())
  True
}

fn context(tx: Transaction, own: OutputReference, redeemer: WalletRedeemer) -> ScriptContext {
  ScriptContext {
    transaction: Transaction { ..tx, redeemers: [Pair(Spend(own), as_data(redeemer))] },
    redeemer: as_data(redeemer),
    info: Spending { output: own, datum: None },
  }
}

test show_contexts() {
  trace @"ctx_pay": cbor.serialise(context(pay_tx(), ref_of(0), Authorize(assertion_pay())))
  trace @"ctx_consolidate_1": cbor.serialise(
    context(consolidate_tx(), ref_of(1), Authorize(assertion_consolidate())),
  )
  trace @"ctx_consolidate_2": cbor.serialise(context(consolidate_tx(), ref_of(2), Delegate))
  trace @"ctx_pay_real": cbor.serialise(context(pay_tx(), ref_of(0), Authorize(assertion_real())))
  True
}

test accepts_a_real_touch_id_assertion() {
  // A throwaway passkey, Touch ID in Chrome on macOS, approving the test payment.
  wallet.spend(passkey_real, None, Authorize(assertion_real()), ref_of(0), pay_tx())
}

test real_assertion_rejects_a_changed_payment() {
  let outputs = [key_output(payee_key, 11_000_000), wallet_output(38_500_000)]
  !wallet.spend(passkey_real, None, Authorize(assertion_real()), ref_of(0), tx_with([wallet_input(0, 50_000_000)], outputs))
}

test real_assertion_rejects_another_wallet() {
  !wallet.spend(passkey_1, None, Authorize(assertion_real()), ref_of(0), pay_tx())
}

test pays_with_change_back_to_the_wallet() {
  wallet.spend(passkey_1, None, Authorize(assertion_pay()), ref_of(0), pay_tx())
}

test consolidates_three_deposits_with_one_passkey_check() {
  and {
    wallet.spend(passkey_1, None, Authorize(assertion_consolidate()), ref_of(1), consolidate_tx()),
    wallet.spend(passkey_1, None, Delegate, ref_of(2), consolidate_tx()),
    wallet.spend(passkey_1, None, Delegate, ref_of(3), consolidate_tx()),
  }
}

test rejects_changed_amount() {
  let outputs = [key_output(payee_key, 11_000_000), wallet_output(38_500_000)]
  !wallet.spend(passkey_1, None, Authorize(assertion_pay()), ref_of(0), tx_with([wallet_input(0, 50_000_000)], outputs))
}

test rejects_redirected_payment() {
  let outputs = [key_output(thief_key, 10_000_000), wallet_output(39_500_000)]
  !wallet.spend(passkey_1, None, Authorize(assertion_pay()), ref_of(0), tx_with([wallet_input(0, 50_000_000)], outputs))
}

test rejects_extra_output() {
  let outputs = list.concat(pay_outputs(), [key_output(thief_key, 1_000_000)])
  !wallet.spend(passkey_1, None, Authorize(assertion_pay()), ref_of(0), tx_with([wallet_input(0, 50_000_000)], outputs))
}

test rejects_added_input() {
  let inputs =
    [wallet_input(0, 50_000_000), Input { output_reference: ref_of(9), output: key_output(thief_key, 2_000_000) }]
  !wallet.spend(passkey_1, None, Authorize(assertion_pay()), ref_of(0), tx_with(inputs, pay_outputs()))
}

test rejects_another_passkeys_approval() {
  // Passkey 2 approved exactly this transaction, but this wallet belongs to passkey 1.
  !wallet.spend(passkey_1, None, Authorize(assertion_other_passkey()), ref_of(0), pay_tx())
}

test rejects_approval_without_user_verification() {
  // Validly signed, but the authenticator reports the user present and not verified.
  !wallet.spend(passkey_1, None, Authorize(assertion_no_uv()), ref_of(0), pay_tx())
}

test rejects_registration_ceremony() {
  // Validly signed clientDataJSON of type webauthn.create.
  !wallet.spend(passkey_1, None, Authorize(assertion_create()), ref_of(0), pay_tx())
}

test rejects_reordered_client_data() {
  // Validly signed, but the challenge isn't where the limited verification algorithm expects it.
  !wallet.spend(passkey_1, None, Authorize(assertion_reordered()), ref_of(0), pay_tx())
}

test rejects_tampered_signature() {
  let a = assertion_pay()
  and {
    !wallet.spend(passkey_1, None, Authorize(Assertion { ..a, signature: flip(a.signature, 7) }), ref_of(0), pay_tx()),
    !wallet.spend(passkey_1, None, Authorize(Assertion { ..a, signature: flip(a.signature, 40) }), ref_of(0), pay_tx()),
    !wallet.spend(passkey_1, None, Authorize(Assertion { ..a, client_data_json: flip(a.client_data_json, 100) }), ref_of(0), pay_tx()),
  }
}

test rejects_wrong_hints() {
  let a = assertion_pay()
  and {
    !wallet.spend(passkey_1, None, Authorize(Assertion { ..a, s_inverse: a.s_inverse + 1 }), ref_of(0), pay_tx()),
    !wallet.spend(passkey_1, None, Authorize(Assertion { ..a, r_y: a.r_y + 1 }), ref_of(0), pay_tx()),
    !wallet.spend(passkey_1, None, Authorize(Assertion { ..a, v1: a.v1 + 1 }), ref_of(0), pay_tx()),
    !wallet.spend(passkey_1, None, Authorize(Assertion { ..a, i3: a.i3 + 1 }), ref_of(0), pay_tx()),
  }
}

test first_wallet_input_must_carry_the_approval() fail {
  wallet.spend(passkey_1, None, Delegate, ref_of(1), consolidate_tx())
}

test only_inputs_from_this_wallet_can_carry_the_approval() fail {
  // An input from some other script comes first; this wallet's first input still needs approval.
  let other =
    Input {
      output_reference: ref_of(0),
      output: Output { ..key_output(thief_key, 5_000_000), address: from_script(#"0101010101010101010101010101010101010101010101010101010101") },
    }
  wallet.spend(passkey_1, None, Delegate, ref_of(1), tx_with([other, wallet_input(1, 20_000_000)], consolidate_outputs()))
}

test fails_when_own_input_missing() fail {
  wallet.spend(passkey_1, None, Authorize(assertion_pay()), ref_of(0), tx_with([], pay_outputs()))
}
