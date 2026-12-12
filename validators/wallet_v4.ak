//// v4 of the passkey wallet: v3, gated on the quantum canary, plus a post-quantum recovery key.
////
//// - Authorize(assertion): the passkey (P-256, WebAuthn) approves intent_v4, and a reference input
////   holds the canary token. Claiming the canary burns the token, so once someone shows they can
////   break elliptic-curve keys, the passkey path closes for every v4 wallet at once.
//// - Recover(signature): the wallet's WOTS+C key (hash-based, one-time) approves intent_v4, and no
////   output pays back to the wallet. Works with or without the canary. Use it once: it is meant to
////   sweep the wallet (and deregister its stake and DRep credentials) to a fresh wallet.
//// - Delegate: every other run of the script in the transaction; see passkey_wallet_v3.is_checker.

use aiken/builtin
use cardano/script_context.{ScriptContext}
use passkey_wallet_v3.{is_checker, own_credential}
use passkey_wallet_v4.{has_canary, intent_v4, pays_nothing_to}
use webauthn.{Assertion}
use wotsc

pub type WalletRedeemer {
  /// On the run that checks the passkey (needs the canary).
  Authorize(Assertion)
  /// On any other run of the wallet's script in the transaction.
  Delegate
  /// On the run that checks the recovery key: a 2,080-byte WOTS+C signature.
  Recover(ByteArray)
}

validator wallet_v4(passkey: ByteArray, canary: ByteArray, recovery: ByteArray) {
  else(ctx: ScriptContext) {
    let raw: Data = ctx
    let f = builtin.snd_pair(builtin.un_constr_data(raw))
    let tx = builtin.head_list(f)
    let redeemer = builtin.head_list(builtin.tail_list(f))
    let info = builtin.head_list(builtin.tail_list(builtin.tail_list(f)))
    let cred = own_credential(tx, info)
    if is_checker(tx, info, cred) {
      let t = builtin.snd_pair(builtin.un_constr_data(tx))
      expect r: WalletRedeemer = redeemer
      when r is {
        Authorize(assertion) ->
          has_canary(builtin.un_list_data(builtin.head_list(builtin.tail_list(t))), canary) && webauthn.verify(
            passkey,
            assertion,
            intent_v4(tx),
          )
        Recover(sig) ->
          pays_nothing_to(
            builtin.un_list_data(builtin.head_list(builtin.tail_list(builtin.tail_list(t)))),
            cred,
          ) && wotsc.verify(recovery, intent_v4(tx), sig)
        Delegate -> False
      }
    } else {
      True
    }
  }
}
