//// Entry point for measuring the half-size P-256 verifier on its own with the judge, in the
//// argument layout of cardanobikes/plutus-secp256r1 plus the hints:
//// pk (64 bytes, x || y), hash (32 bytes), sig (64 bytes, r || s), then w, rx, ry, v1, v2, i1, i2, i3.

use aiken/builtin
use p256h

pub fn verify(
  pk: Data,
  h: Data,
  sig: Data,
  w: Data,
  rx: Data,
  ry: Data,
  v1: Data,
  v2: Data,
  i1: Data,
  i2: Data,
  i3: Data,
) -> Bool {
  let pk = builtin.un_b_data(pk)
  let h = builtin.un_b_data(h)
  let sig = builtin.un_b_data(sig)
  and {
    builtin.length_of_bytearray(pk) == 64,
    builtin.length_of_bytearray(h) == 32,
    builtin.length_of_bytearray(sig) == 64,
    p256h.verify(
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(0, 32, pk)),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(32, 32, pk)),
      builtin.bytearray_to_integer(True, h),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(0, 32, sig)),
      builtin.bytearray_to_integer(True, builtin.slice_bytearray(32, 32, sig)),
      builtin.un_i_data(w),
      builtin.un_i_data(rx),
      builtin.un_i_data(ry),
      builtin.un_i_data(v1),
      builtin.un_i_data(v2),
      builtin.un_i_data(i1),
      builtin.un_i_data(i2),
      builtin.un_i_data(i3),
    ),
  }
}
