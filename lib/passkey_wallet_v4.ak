//// v4: v3 gated on the quantum canary, with a WOTS+C recovery key (BIKES/passkey-wallet/v4).
//// The passkey path needs the canary token in a reference input, so it closes once the canary is
//// claimed; the recovery path (a one-time, hash-based WOTS+C key) works at any time.
//// v3: v2 with the BIKES domain tag (BIKES/passkey-wallet/v3); a v2 approval is refused.
//// v2: the passkey also controls the wallet's stake and DRep credentials, and the challenge covers
//// certificates, withdrawals, votes, the fee and the validity range as well as inputs and outputs.
//// Same logic as cardano-slh-dsa-wallet's v2, written with builtins on the raw ScriptContext so the
//// signed bytes are exactly the ledger's.

use aiken/builtin
use aiken/crypto.{blake2b_256}
use aiken/primitive/bytearray

/// Domain tag, so a v2 approval can't be reused as a v1 approval or for anything else.
pub const domain_v4 = "BIKES/passkey-wallet/v4"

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
pub fn intent_v4(tx: Data) -> ByteArray {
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
    bytearray.concat(domain_v4, builtin.serialise_data(builtin.list_data(picked))),
  )
}

/// The payment credential of a TxOut.
fn out_credential(output: Data) -> Data {
  field0(field0(output))
}

/// No output pays to the wallet's payment credential (the recovery path empties the wallet: its
/// one-time key must not be needed again).
pub fn pays_nothing_to(outputs: List<Data>, cred: Data) -> Bool {
  when outputs is {
    [] -> True
    [o, ..rest] -> out_credential(o) != cred && pays_nothing_to(rest, cred)
  }
}

/// Some reference input holds exactly one canary token (policy `canary`, empty name).
pub fn has_canary(ref_inputs: List<Data>, canary: ByteArray) -> Bool {
  when ref_inputs is {
    [] -> False
    [i, ..rest] -> {
      let value =
        builtin.un_map_data(
          builtin.head_list(builtin.tail_list(fields(builtin.head_list(builtin.tail_list(fields(i)))))),
        )
      if holds(value, canary) {
        True
      } else {
        has_canary(rest, canary)
      }
    }
  }
}

fn holds(value: Pairs<Data, Data>, canary: ByteArray) -> Bool {
  when value is {
    [] -> False
    [Pair(p, names), ..rest] ->
      if builtin.un_b_data(p) == canary {
        quantity(builtin.un_map_data(names)) == 1
      } else {
        holds(rest, canary)
      }
  }
}

fn quantity(names: Pairs<Data, Data>) -> Int {
  when names is {
    [] -> 0
    [Pair(n, q), ..rest] ->
      if builtin.un_b_data(n) == "" {
        builtin.un_i_data(q)
      } else {
        quantity(rest)
      }
  }
}
