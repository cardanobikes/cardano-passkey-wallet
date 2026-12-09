//// WebAuthn assertion check for a passkey: the challenge inside clientDataJSON must be the
//// expected 32-byte message, the authenticator must report the user present and verified, and
//// the P-256 signature must cover authenticatorData || SHA-256(clientDataJSON).

use aiken/builtin
use aiken/crypto.{sha2_256}
use aiken/primitive/bytearray
use p256h

/// What a passkey returns for one approval, plus the hints for the verifier (see p256h.ak and
/// gen/p256_half.py, which computes them).
pub type Assertion {
  authenticator_data: ByteArray,
  client_data_json: ByteArray,
  /// r || s, 64 bytes.
  signature: ByteArray,
  /// s^-1 mod n.
  s_inverse: Int,
  /// R = u1 G + u2 Q in affine coordinates; its x is r or r + n.
  r_x: Int,
  r_y: Int,
  /// The short pair: v1 = v2 u2 mod n, 0 < v2 < 2^128, |v1| < 2^128.
  v1: Int,
  v2: Int,
  /// Inverses of the products of the x differences in the three layers of the table.
  i1: Int,
  i2: Int,
  i3: Int,
}

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

/// `{"type":"webauthn.get","challenge":"`
const prefix =
  #"7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22"

fn ch(i: Int) -> Int {
  builtin.index_bytearray(alphabet, i)
}

/// Encodes 3-byte groups i, i - 1, ..., 0 of `b` in front of `acc`.
fn groups(b: ByteArray, i: Int, acc: ByteArray) -> ByteArray {
  if i < 0 {
    acc
  } else {
    let k = 3 * i
    let v =
      builtin.index_bytearray(b, k) * 65536 + builtin.index_bytearray(b, k + 1) * 256 + builtin.index_bytearray(
        b,
        k + 2,
      )
    groups(
      b,
      i - 1,
      builtin.cons_bytearray(
        ch(v / 262144),
        builtin.cons_bytearray(
          ch(v / 4096 % 64),
          builtin.cons_bytearray(ch(v / 64 % 64), builtin.cons_bytearray(ch(v % 64), acc)),
        ),
      ),
    )
  }
}

/// base64url without padding of a 32-byte string: 43 characters.
pub fn base64url_32(b: ByteArray) -> ByteArray {
  let t = ( builtin.index_bytearray(b, 30) * 256 + builtin.index_bytearray(b, 31) ) * 4
  groups(
    b,
    9,
    builtin.cons_bytearray(
      ch(t / 4096),
      builtin.cons_bytearray(ch(t / 64 % 64), builtin.cons_bytearray(ch(t % 64), #"")),
    ),
  )
}

/// True when `a` is the passkey `pk` (x || y, 64 bytes) approving `challenge` (32 bytes).
/// clientDataJSON is checked with WebAuthn's limited verification algorithm: it must start with
/// `{"type":"webauthn.get","challenge":"<base64url(challenge)>"`, as browsers serialize it.
pub fn verify(pk: ByteArray, a: Assertion, challenge: ByteArray) -> Bool {
  let Assertion {
    authenticator_data,
    client_data_json,
    signature,
    s_inverse,
    r_x,
    r_y,
    v1,
    v2,
    i1,
    i2,
    i3,
  } = a
  and {
    builtin.length_of_bytearray(signature) == 64,
    builtin.length_of_bytearray(authenticator_data) >= 37,
    // flags: user present (bit 0) and user verified (bit 2)
    builtin.index_bytearray(authenticator_data, 32) % 2 == 1,
    builtin.index_bytearray(authenticator_data, 32) / 4 % 2 == 1,
    builtin.slice_bytearray(0, 80, client_data_json) == bytearray.concat(
      prefix,
      bytearray.concat(base64url_32(challenge), "\""),
    ),
    p256h.verify(
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(0, 32, pk)),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(32, 32, pk)),
      builtin.bytearray_to_integer(
        True,
        sha2_256(bytearray.concat(authenticator_data, sha2_256(client_data_json))),
      ),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(0, 32, signature)),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(32, 32, signature)),
      s_inverse,
      r_x,
      r_y,
      v1,
      v2,
      i1,
      i2,
      i3,
    ),
  }
}

test base64url_0() {
  base64url_32(#"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f") == #"41414543417751464267634943516f4c4441304f4478415245684d554652595847426b6147787764486838"
}

test base64url_1() {
  base64url_32(#"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") == #"5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f38"
}

test base64url_2() {
  base64url_32(#"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881") == #"4c5845575172636d73455142596e79702d3677793963685444374751504d54624169574846354961534945"
}
