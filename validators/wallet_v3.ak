//// v3 of the passkey wallet (v2 with the BIKES domain tag): one passkey for spending, staking and governance.
////
//// The script hash is the wallet's payment credential, its stake credential and its DRep
//// credential. It runs for spending, withdrawals, certificates and votes, and refuses minting and
//// proposing. One run per transaction checks the passkey (see passkey_wallet_v3.is_checker); the
//// others defer to it. The challenge is passkey_wallet_v3.intent_v3, which also covers
//// certificates, withdrawals, votes, the fee and the validity range.

use aiken/builtin
use cardano/script_context.{ScriptContext}
use passkey_wallet_v3.{intent_v3, is_checker, own_credential}
use webauthn.{Assertion}

pub type WalletRedeemer {
  /// On the run that checks the passkey.
  Authorize(Assertion)
  /// On any other run of the wallet's script in the transaction.
  Delegate
}

validator wallet_v3(passkey: ByteArray) {
  else(ctx: ScriptContext) {
    let raw: Data = ctx
    let f = builtin.snd_pair(builtin.un_constr_data(raw))
    let tx = builtin.head_list(f)
    let redeemer = builtin.head_list(builtin.tail_list(f))
    let info = builtin.head_list(builtin.tail_list(builtin.tail_list(f)))
    let cred = own_credential(tx, info)
    if is_checker(tx, info, cred) {
      expect Authorize(assertion): WalletRedeemer = redeemer
      webauthn.verify(passkey, assertion, intent_v3(tx))
    } else {
      True
    }
  }
}
