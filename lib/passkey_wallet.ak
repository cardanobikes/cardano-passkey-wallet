//// The message a passkey approves when it spends from the wallet.

use aiken/cbor
use aiken/crypto.{blake2b_256}
use aiken/primitive/bytearray
use cardano/transaction.{Output, OutputReference}

/// Domain tag, so a wallet approval can't be reused as an approval for anything else.
pub const domain = "cardanochest/passkey-wallet/v1"

/// The 32-byte challenge the passkey signs: every input the transaction spends and every output it
/// creates. Input references are unique and consumed once, so an approval can't be replayed, and
/// binding the outputs means nobody can redirect the funds. It can't be the transaction id: the
/// body commits to the redeemer through script_data_hash, and the redeemer carries the approval.
pub fn intent(inputs: List<OutputReference>, outputs: List<Output>) -> ByteArray {
  blake2b_256(
    bytearray.concat(
      domain,
      bytearray.concat(cbor.serialise(inputs), cbor.serialise(outputs)),
    ),
  )
}
