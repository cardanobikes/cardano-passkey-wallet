//// P-256 ECDSA verification with half-size scalars, in plain Aiken (v1.1.21).
////
//// Antipa, Brown, Gallant, Lambert, Struik and Vanstone, "Accelerated verification of ECDSA
//// signatures" (SAC 2005). Instead of computing u1 G + u2 Q with 256-bit scalars, the wallet
//// supplies R = u1 G + u2 Q and a short pair (v1, v2) with v1 = v2 u2 mod n, both under 2^128.
//// With t = v2 u1 mod n = t0 + t1 2^128 and G' = 2^128 G, the script checks
////
////     t0 G + t1 G' + v1 Q - v2 R = O
////
//// with 128-bit scalars: half the doublings of the plain check. v2 is nonzero and below n, which
//// is prime, so this holds exactly when R = u1 G + u2 Q. The table of the 15 sums of G, G', Q and
//// -R is built in affine form with three batched inversions, which arrive as hints.
////
//// The checks follow EIP-7951 as in p256.ak: r and s in [1, n - 1], the key on the curve, and
//// r == x(R) mod n. Any s is accepted. A mixed addition of a point to itself, which the formula
//// can't do, fails the check instead of producing a wrong result. gen/p256_half.py is the model
//// and computes the hints.
////
//// The curve constants are read once from one bytestring and passed down as variables: Aiken
//// inlines a constant at every use, and P-256's prime alone is used about 80 times.

use aiken/builtin.{
  bytearray_to_integer, integer_to_bytearray, mod_integer, read_bit,
  slice_bytearray,
}

/// p, n, Gx, Gy, then G' = 2^128 G and G + G', 32 bytes each.
const k =
  #"ffffffff00000001000000000000000000000000ffffffffffffffffffffffffffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325516b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5447d739beedb5e67fb982fd588c6766efc35ff7dc297eac357c84fc9d789bd852d4825ab834131eee12e9d953a4aaff73d349b95a7fae5000c7e33c972e25b32ef9519328a9c72ffddc6068bb91dfc60ef7fbd2b1a0a11b713949c932a1d367f611e9fc37dbb2c9bc1ee9807022c219c23183b0895ca1740196035a77376d8a8"

const b =
  41058363725152142129326129780047268409114441015993725554835256314039467401291

/// 2^128
const h = 340282366920938463463374607431768211456

fn md(x: Int, m: Int) -> Int {
  mod_integer(x, m)
}

fn word(i: Int) -> Int {
  bytearray_to_integer(True, slice_bytearray(32 * i, 32, k))
}

fn on_curve(x: Int, y: Int, pp: Int) -> Bool {
  x < pp && y < pp && md(y * y - ( x * x * x - 3 * x + b ), pp) == 0
}

/// The multi-scalar multiplication: bit i of t0, t1, |v1| and v2 picks one of the 15 table points.
/// True when the sum is the point at infinity.
fn msm(
  i: Int,
  x: Int,
  y: Int,
  z: Int,
  t0b: ByteArray,
  t1b: ByteArray,
  ab: ByteArray,
  vb: ByteArray,
  pp: Int,
  t1x: Int,
  t1y: Int,
  t2x: Int,
  t2y: Int,
  t3x: Int,
  t3y: Int,
  t4x: Int,
  t4y: Int,
  t5x: Int,
  t5y: Int,
  t6x: Int,
  t6y: Int,
  t7x: Int,
  t7y: Int,
  t8x: Int,
  t8y: Int,
  t9x: Int,
  t9y: Int,
  t10x: Int,
  t10y: Int,
  t11x: Int,
  t11y: Int,
  t12x: Int,
  t12y: Int,
  t13x: Int,
  t13y: Int,
  t14x: Int,
  t14y: Int,
  t15x: Int,
  t15y: Int,
) -> Bool {
  if i < 0 {
    z == 0
  } else {
    // doubling (a = -3). Some results stay unreduced: every path below reduces before the next
    // bit, so sizes stay bounded, and z1 is zero exactly when the point is at infinity.
    let d = z * z
    let g = y * y
    let be = x * g
    let a = md(3 * ( x - d ) * ( x + d ), pp)
    let x1 = a * a - 8 * be
    let z1 = 2 * y * z
    let y1 = a * ( 4 * be - x1 ) - 8 * g * g
    // mixed addition of a table point, then the next bit
    let add =
      fn(px: Int, py: Int) {
        if z1 == 0 {
          msm(
            i - 1,
            px,
            py,
            1,
            t0b,
            t1b,
            ab,
            vb,
            pp,
            t1x,
            t1y,
            t2x,
            t2y,
            t3x,
            t3y,
            t4x,
            t4y,
            t5x,
            t5y,
            t6x,
            t6y,
            t7x,
            t7y,
            t8x,
            t8y,
            t9x,
            t9y,
            t10x,
            t10y,
            t11x,
            t11y,
            t12x,
            t12y,
            t13x,
            t13y,
            t14x,
            t14y,
            t15x,
            t15y,
          )
        } else {
          let zs = z1 * z1
          let hh = md(px * zs - x1, pp)
          let rr = md(py * z1 * zs - y1, pp)
          if hh == 0 && rr == 0 {
            // the same point twice: not something this formula adds
            False
          } else {
            let h2 = hh * hh
            let h3 = hh * h2
            let xh2 = x1 * h2
            let x3 = md(rr * rr - h3 - 2 * xh2, pp)
            let y3 = md(rr * ( xh2 - x3 ) - y1 * h3, pp)
            msm(
              i - 1,
              x3,
              y3,
              md(z1 * hh, pp),
              t0b,
              t1b,
              ab,
              vb,
              pp,
              t1x,
              t1y,
              t2x,
              t2y,
              t3x,
              t3y,
              t4x,
              t4y,
              t5x,
              t5y,
              t6x,
              t6y,
              t7x,
              t7y,
              t8x,
              t8y,
              t9x,
              t9y,
              t10x,
              t10y,
              t11x,
              t11y,
              t12x,
              t12y,
              t13x,
              t13y,
              t14x,
              t14y,
              t15x,
              t15y,
            )
          }
        }
      }
    if read_bit(vb, i) {
      if read_bit(ab, i) {
        if read_bit(t1b, i) {
          if read_bit(t0b, i) {
            add(t15x, t15y)
          } else {
            add(t14x, t14y)
          }
        } else {
          if read_bit(t0b, i) {
            add(t13x, t13y)
          } else {
            add(t12x, t12y)
          }
        }
      } else {
        if read_bit(t1b, i) {
          if read_bit(t0b, i) {
            add(t11x, t11y)
          } else {
            add(t10x, t10y)
          }
        } else {
          if read_bit(t0b, i) {
            add(t9x, t9y)
          } else {
            add(t8x, t8y)
          }
        }
      }
    } else {
      if read_bit(ab, i) {
        if read_bit(t1b, i) {
          if read_bit(t0b, i) {
            add(t7x, t7y)
          } else {
            add(t6x, t6y)
          }
        } else {
          if read_bit(t0b, i) {
            add(t5x, t5y)
          } else {
            add(t4x, t4y)
          }
        }
      } else {
        if read_bit(t1b, i) {
          if read_bit(t0b, i) {
            add(t3x, t3y)
          } else {
            add(t2x, t2y)
          }
        } else {
          if read_bit(t0b, i) {
            add(t1x, t1y)
          } else {
            msm(
              i - 1,
              md(x1, pp),
              md(y1, pp),
              md(z1, pp),
              t0b,
              t1b,
              ab,
              vb,
              pp,
              t1x,
              t1y,
              t2x,
              t2y,
              t3x,
              t3y,
              t4x,
              t4y,
              t5x,
              t5y,
              t6x,
              t6y,
              t7x,
              t7y,
              t8x,
              t8y,
              t9x,
              t9y,
              t10x,
              t10y,
              t11x,
              t11y,
              t12x,
              t12y,
              t13x,
              t13y,
              t14x,
              t14y,
              t15x,
              t15y,
            )
          }
        }
      }
    }
  }
}

/// The table's third layer: T15 = T7 + R'. Then the multiplication, over t0, t1, |v1| and v2.
fn layer3(
  tb: ByteArray,
  ab: ByteArray,
  vb: ByteArray,
  pp: Int,
  t1x: Int,
  t1y: Int,
  t2x: Int,
  t2y: Int,
  t3x: Int,
  t3y: Int,
  t4x: Int,
  t4y: Int,
  t5x: Int,
  t5y: Int,
  t6x: Int,
  t6y: Int,
  t7x: Int,
  t7y: Int,
  t8x: Int,
  t8y: Int,
  t9x: Int,
  t9y: Int,
  t10x: Int,
  t10y: Int,
  t11x: Int,
  t11y: Int,
  t12x: Int,
  t12y: Int,
  t13x: Int,
  t13y: Int,
  t14x: Int,
  t14y: Int,
  i3: Int,
) -> Bool {
  if md(( t8x - t7x ) * i3, pp) == 1 {
    let l = md(( t8y - t7y ) * i3, pp)
    let t15x = md(l * l - t7x - t8x, pp)
    let t15y = md(l * ( t7x - t15x ) - t7y, pp)
    msm(
      127,
      0,
      1,
      0,
      slice_bytearray(16, 16, tb),
      slice_bytearray(0, 16, tb),
      ab,
      vb,
      pp,
      t1x,
      t1y,
      t2x,
      t2y,
      t3x,
      t3y,
      t4x,
      t4y,
      t5x,
      t5y,
      t6x,
      t6y,
      t7x,
      t7y,
      t8x,
      t8y,
      t9x,
      t9y,
      t10x,
      t10y,
      t11x,
      t11y,
      t12x,
      t12y,
      t13x,
      t13y,
      t14x,
      t14y,
      t15x,
      t15y,
    )
  } else {
    False
  }
}

/// The table's second layer, one batched inversion: T7 = T3 + Q', T11 = T3 + R', T13 = T5 + R',
/// T14 = T6 + R'.
fn layer2(
  tb: ByteArray,
  ab: ByteArray,
  vb: ByteArray,
  pp: Int,
  t1x: Int,
  t1y: Int,
  t2x: Int,
  t2y: Int,
  t3x: Int,
  t3y: Int,
  t4x: Int,
  t4y: Int,
  t5x: Int,
  t5y: Int,
  t6x: Int,
  t6y: Int,
  t8x: Int,
  t8y: Int,
  t9x: Int,
  t9y: Int,
  t10x: Int,
  t10y: Int,
  t12x: Int,
  t12y: Int,
  i2: Int,
  i3: Int,
) -> Bool {
  let d1 = md(t4x - t3x, pp)
  let d2 = md(t8x - t3x, pp)
  let d3 = md(t8x - t5x, pp)
  let d4 = md(t8x - t6x, pp)
  let c2 = md(d1 * d2, pp)
  let c3 = md(c2 * d3, pp)
  if md(c3 * d4 * i2, pp) == 1 {
    let k4 = md(i2 * c3, pp)
    let a3 = md(i2 * d4, pp)
    let k3 = md(a3 * c2, pp)
    let a2 = md(a3 * d3, pp)
    let k2 = md(a2 * d1, pp)
    let k1 = md(a2 * d2, pp)
    let l7 = md(( t4y - t3y ) * k1, pp)
    let t7x = md(l7 * l7 - t3x - t4x, pp)
    let t7y = md(l7 * ( t3x - t7x ) - t3y, pp)
    let l11 = md(( t8y - t3y ) * k2, pp)
    let t11x = md(l11 * l11 - t3x - t8x, pp)
    let t11y = md(l11 * ( t3x - t11x ) - t3y, pp)
    let l13 = md(( t8y - t5y ) * k3, pp)
    let t13x = md(l13 * l13 - t5x - t8x, pp)
    let t13y = md(l13 * ( t5x - t13x ) - t5y, pp)
    let l14 = md(( t8y - t6y ) * k4, pp)
    let t14x = md(l14 * l14 - t6x - t8x, pp)
    let t14y = md(l14 * ( t6x - t14x ) - t6y, pp)
    layer3(
      tb,
      ab,
      vb,
      pp,
      t1x,
      t1y,
      t2x,
      t2y,
      t3x,
      t3y,
      t4x,
      t4y,
      t5x,
      t5y,
      t6x,
      t6y,
      t7x,
      t7y,
      t8x,
      t8y,
      t9x,
      t9y,
      t10x,
      t10y,
      t11x,
      t11y,
      t12x,
      t12y,
      t13x,
      t13y,
      t14x,
      t14y,
      i3,
    )
  } else {
    False
  }
}

/// The table's first layer, one batched inversion: T5 = G + Q', T6 = G' + Q', T9 = G + R',
/// T10 = G' + R', T12 = Q' + R'.
fn layer1(
  tb: ByteArray,
  ab: ByteArray,
  vb: ByteArray,
  pp: Int,
  t1x: Int,
  t1y: Int,
  t2x: Int,
  t2y: Int,
  t3x: Int,
  t3y: Int,
  t4x: Int,
  t4y: Int,
  t8x: Int,
  t8y: Int,
  i1: Int,
  i2: Int,
  i3: Int,
) -> Bool {
  let d1 = md(t4x - t1x, pp)
  let d2 = md(t4x - t2x, pp)
  let d3 = md(t8x - t1x, pp)
  let d4 = md(t8x - t2x, pp)
  let d5 = md(t8x - t4x, pp)
  let c2 = md(d1 * d2, pp)
  let c3 = md(c2 * d3, pp)
  let c4 = md(c3 * d4, pp)
  if md(c4 * d5 * i1, pp) == 1 {
    let k5 = md(i1 * c4, pp)
    let a4 = md(i1 * d5, pp)
    let k4 = md(a4 * c3, pp)
    let a3 = md(a4 * d4, pp)
    let k3 = md(a3 * c2, pp)
    let a2 = md(a3 * d3, pp)
    let k2 = md(a2 * d1, pp)
    let k1 = md(a2 * d2, pp)
    let l5 = md(( t4y - t1y ) * k1, pp)
    let t5x = md(l5 * l5 - t1x - t4x, pp)
    let t5y = md(l5 * ( t1x - t5x ) - t1y, pp)
    let l6 = md(( t4y - t2y ) * k2, pp)
    let t6x = md(l6 * l6 - t2x - t4x, pp)
    let t6y = md(l6 * ( t2x - t6x ) - t2y, pp)
    let l9 = md(( t8y - t1y ) * k3, pp)
    let t9x = md(l9 * l9 - t1x - t8x, pp)
    let t9y = md(l9 * ( t1x - t9x ) - t1y, pp)
    let l10 = md(( t8y - t2y ) * k4, pp)
    let t10x = md(l10 * l10 - t2x - t8x, pp)
    let t10y = md(l10 * ( t2x - t10x ) - t2y, pp)
    let l12 = md(( t8y - t4y ) * k5, pp)
    let t12x = md(l12 * l12 - t4x - t8x, pp)
    let t12y = md(l12 * ( t4x - t12x ) - t4y, pp)
    layer2(
      tb,
      ab,
      vb,
      pp,
      t1x,
      t1y,
      t2x,
      t2y,
      t3x,
      t3y,
      t4x,
      t4y,
      t5x,
      t5y,
      t6x,
      t6y,
      t8x,
      t8y,
      t9x,
      t9y,
      t10x,
      t10y,
      t12x,
      t12y,
      i2,
      i3,
    )
  } else {
    False
  }
}

/// Verifies an ECDSA P-256 signature (r, s) on the message hash e under the key (qx, qy).
/// Hints, from gen/p256_half.py: w = s^-1 mod n; R = (rx, ry); the short pair (v1, v2); and the
/// inverses i1, i2, i3 of the products of the x differences in each layer of the table.
/// Wrong hints make it fail.
pub fn verify(
  qx: Int,
  qy: Int,
  e: Int,
  r: Int,
  s: Int,
  w: Int,
  rx: Int,
  ry: Int,
  v1: Int,
  v2: Int,
  i1: Int,
  i2: Int,
  i3: Int,
) -> Bool {
  let pp = word(0)
  let nn = word(1)
  if and {
    0 < r,
    r < nn,
    0 < s,
    s < nn,
    on_curve(qx, qy, pp),
    mod_integer(s * w, nn) == 1,
    mod_integer(rx, nn) == r,
    on_curve(rx, ry, pp),
    0 < v2,
    v2 < h,
    -h < v1,
    v1 < h,
    mod_integer(v1 - v2 * mod_integer(r * w, nn), nn) == 0,
  } {
    // Q' carries the sign of v1, and R' = -R.
    let a =
      if v1 < 0 {
        -v1
      } else {
        v1
      }
    let qy1 =
      if v1 < 0 {
        pp - qy
      } else {
        qy
      }
    layer1(
      integer_to_bytearray(
        True,
        32,
        mod_integer(v2 * mod_integer(e * w, nn), nn),
      ),
      integer_to_bytearray(True, 16, a),
      integer_to_bytearray(True, 16, v2),
      pp,
      word(2),
      word(3),
      word(4),
      word(5),
      word(6),
      word(7),
      qx,
      qy1,
      rx,
      pp - ry,
      i1,
      i2,
      i3,
    )
  } else {
    False
  }
}
