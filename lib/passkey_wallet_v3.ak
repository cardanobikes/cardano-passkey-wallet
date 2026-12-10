//// v3: v2 with the BIKES domain tag (BIKES/passkey-wallet/v3); a v2 approval is refused.
//// v2: the passkey also controls the wallet's stake and DRep credentials, and the challenge covers
//// certificates, withdrawals, votes, the fee and the validity range as well as inputs and outputs.
//// Same logic as cardano-slh-dsa-wallet's v2, written with builtins on the raw ScriptContext so the
//// signed bytes are exactly the ledger's.

use aiken/builtin
use aiken/crypto.{blake2b_256}
use aiken/primitive/bytearray

/// Domain tag, so a v2 approval can't be reused as a v1 approval or for anything else.
pub const domain_v3 = "BIKES/passkey-wallet/v3"

fn fields(d: Data) -> List<Data> {
  builtin.snd_pair(builtin.un_constr_data(d))
}

fn tag(d: Data) -> Int {
  builtin.fst_pair(builtin.un_constr_data(d))
}

fn field0(d: Data) -> Data {
  builtin.head_list(fields(d))
}

fn refs(inputs: List<Data>) -> List<Data> {
  when inputs is {
    [] -> []
    [i, ..rest] -> [field0(i), ..refs(rest)]
  }
}

fn drop(l: List<Data>, n: Int) -> List<Data> {
  if n == 0 {
    l
  } else {
    drop(builtin.tail_list(l), n - 1)
  }
}

/// blake2b_256(domain || serialiseData([input refs, outputs, fee, mint, certificates, withdrawals,
/// validity range, votes, proposals, treasury donation])): TxInfo fields 0 (as refs), 2-7, 12, 13
/// and 15, in TxInfo order.
pub fn intent_v3(tx: Data) -> ByteArray {
  let f = fields(tx)
  let in_refs = builtin.list_data(refs(builtin.un_list_data(builtin.head_list(f))))
  let t2 = drop(f, 2)
  let t7 = drop(t2, 5)
  let t12 = drop(t7, 5)
  let t13 = builtin.tail_list(t12)
  let t15 = drop(t13, 2)
  let picked =
    [
      in_refs, builtin.head_list(t2), builtin.head_list(drop(t2, 1)),
      builtin.head_list(drop(t2, 2)), builtin.head_list(drop(t2, 3)),
      builtin.head_list(drop(t2, 4)), builtin.head_list(t7),
      builtin.head_list(t12), builtin.head_list(t13), builtin.head_list(t15),
    ]
  blake2b_256(
    bytearray.concat(domain_v3, builtin.serialise_data(builtin.list_data(picked))),
  )
}

/// The payment credential of a TxInInfo.
fn payment_credential(input: Data) -> Data {
  field0(field0(builtin.head_list(builtin.tail_list(fields(input)))))
}

/// The credential a ScriptPurpose (or ScriptInfo) is about, for rewarding, certifying and voting: a
/// withdrawal's credential, field 0 of a certificate, field 0 of a voter. Pool certificates and pool
/// voters give a key hash, which never equals a script credential.
fn purpose_credential(p: Data) -> Option<Data> {
  let t = tag(p)
  if t == 2 {
    Some(field0(p))
  } else if t == 3 {
    Some(field0(builtin.head_list(builtin.tail_list(fields(p)))))
  } else if t == 4 {
    Some(field0(field0(p)))
  } else {
    None
  }
}

/// The wallet's credential, as seen by this run. Minting and proposing fail.
pub fn own_credential(tx: Data, info: Data) -> Data {
  let t = tag(info)
  if t == 1 {
    let own_ref = field0(info)
    own_input_credential(builtin.un_list_data(field0(tx)), own_ref)
  } else {
    expect Some(c) = purpose_credential(info)
    c
  }
}

fn own_input_credential(inputs: List<Data>, own_ref: Data) -> Data {
  when inputs is {
    [] -> fail
    [i, ..rest] ->
      if field0(i) == own_ref {
        payment_credential(i)
      } else {
        own_input_credential(rest, own_ref)
      }
  }
}

/// Does this run check the passkey? The wallet's first input if the transaction spends from the
/// wallet, otherwise the first redeemer entry whose credential is the wallet's. Every run of the
/// script in the transaction picks the same one, compared by purpose tag and field 0.
pub fn is_checker(tx: Data, info: Data, cred: Data) -> Bool {
  let f = fields(tx)
  when first_input(builtin.un_list_data(builtin.head_list(f)), cred) is {
    Some(r) -> tag(info) == 1 && r == field0(info)
    None -> {
      let redeemers = builtin.un_map_data(builtin.head_list(drop(f, 9)))
      let p = first_purpose(redeemers, cred)
      tag(p) == tag(info) && field0(p) == field0(info)
    }
  }
}

fn first_input(inputs: List<Data>, cred: Data) -> Option<Data> {
  when inputs is {
    [] -> None
    [i, ..rest] ->
      if payment_credential(i) == cred {
        Some(field0(i))
      } else {
        first_input(rest, cred)
      }
  }
}

fn first_purpose(redeemers: Pairs<Data, Data>, cred: Data) -> Data {
  when redeemers is {
    [] -> fail
    [Pair(p, _), ..rest] ->
      if purpose_credential(p) == Some(cred) {
        p
      } else {
        first_purpose(rest, cred)
      }
  }
}
