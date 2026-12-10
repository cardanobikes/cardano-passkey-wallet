//// Entry point for measuring the hint-based P-256 verifier on its own with the judge, in the
//// argument layout of cardanobikes/plutus-secp256r1 plus the two hints:
//// pk (64 bytes, x || y), hash (32 bytes), sig (64 bytes, r || s), w = s^-1 mod n, G + Q (x, y).

use aiken/builtin
use p256

pub fn verify(pk: Data, h: Data, sig: Data, w: Data, gq_x: Data, gq_y: Data) -> Bool {
  let pk = builtin.un_b_data(pk)
  let h = builtin.un_b_data(h)
  let sig = builtin.un_b_data(sig)
  and {
    builtin.length_of_bytearray(pk) == 64,
    builtin.length_of_bytearray(h) == 32,
    builtin.length_of_bytearray(sig) == 64,
    p256.verify(
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(0, 32, pk)),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(32, 32, pk)),
      builtin.bytearray_to_integer(True, h),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(0, 32, sig)),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(32, 32, sig)),
      builtin.un_i_data(w),
      builtin.un_i_data(gq_x),
      builtin.un_i_data(gq_y),
    ),
  }
}
