//// P-256 ECDSA verification for passkeys, in plain Aiken (v1.1.21).
//// Jacobian coordinates and Shamir's trick over a precomputed affine G + Q.
//// Aiken v1.1.21 has no exp_mod_integer, so the two inversions arrive as hints, each checked
//// with one multiplication: w = s^-1 mod n, and G + Q in affine form.
//// Follows EIP-7951's checks: r and s in [1, n - 1], the key on the curve, R' not at infinity,
//// and r == x(R') mod n. Any s is accepted, since WebAuthn authenticators don't normalize it.
//// The point formulas are the standard incomplete ones: an intermediate sum that hits a doubling
//// or infinity is negligibly unlikely for honest inputs.

use aiken/builtin.{integer_to_bytearray, mod_integer, read_bit}

const p = 115792089210356248762697446949407573530086143415290314195533631308867097853951

const n = 115792089210356248762697446949407573529996955224135760342422259061068512044369

const b = 41058363725152142129326129780047268409114441015993725554835256314039467401291

const gx = 48439561293906451759052585252797914202762949526041747995844080717082404635286

const gy = 36134250956749795798585127919587881956611106672985015071877198253568414405109

fn md(x: Int) -> Int {
  mod_integer(x, p)
}

fn ladder(
  i: Int,
  x: Int,
  y: Int,
  z: Int,
  u1: ByteArray,
  u2: ByteArray,
  qx: Int,
  qy: Int,
  gqx: Int,
  gqy: Int,
  r: Int,
) -> Bool {
  if i < 0 {
    if z == 0 {
      False
    } else {
      let zz = md(z * z)
      md(x - r * zz) == 0 || r + n < p && md(x - ( r + n ) * zz) == 0
    }
  } else {
    // doubling (a = -3)
    let d = md(z * z)
    let g = md(y * y)
    let be = md(x * g)
    let a = md(3 * ( x - d ) * ( x + d ))
    let x1 = md(a * a - 8 * be)
    let z1 = md(( y + z ) * ( y + z ) - g - d)
    let y1 = md(a * ( 4 * be - x1 ) - 8 * g * g)
    let b1 = read_bit(u1, i)
    let b2 = read_bit(u2, i)
    if b1 || b2 {
      let x2 =
        if b1 {
          if b2 {
            gqx
          } else {
            gx
          }
        } else {
          qx
        }
      let y2 =
        if b1 {
          if b2 {
            gqy
          } else {
            gy
          }
        } else {
          qy
        }
      if z1 == 0 {
        ladder(i - 1, x2, y2, 1, u1, u2, qx, qy, gqx, gqy, r)
      } else {
        // mixed addition
        let zs = md(z1 * z1)
        let hh0 = md(x2 * zs - x1)
        let hh = md(hh0 * hh0)
        let ii = 4 * hh
        let j = md(hh0 * ii)
        let rr = 2 * ( y2 * z1 * zs - y1 )
        let v = md(x1 * ii)
        let x3 = md(rr * rr - j - 2 * v)
        let y3 = md(rr * ( v - x3 ) - 2 * y1 * j)
        let z3 = md(( z1 + hh0 ) * ( z1 + hh0 ) - zs - hh)
        ladder(i - 1, x3, y3, z3, u1, u2, qx, qy, gqx, gqy, r)
      }
    } else {
      ladder(i - 1, x1, y1, z1, u1, u2, qx, qy, gqx, gqy, r)
    }
  }
}

/// Verifies an ECDSA P-256 signature (r, s) on the message hash e under the key (qx, qy).
/// `w` must be s^-1 mod n and (gqx, gqy) must be G + Q in affine form; wrong hints make it fail.
pub fn verify(qx: Int, qy: Int, e: Int, r: Int, s: Int, w: Int, gqx: Int, gqy: Int) -> Bool {
  if 0 < r && r < n && 0 < s && s < n && qx < p && qy < p && md(
    qy * qy - ( qx * qx * qx - 3 * qx + b ),
  ) == 0 && mod_integer(s * w, n) == 1 {
    // G + Q in Jacobian form, one mixed addition from G; Z = 2 (qx - gx)
    let hh0 = md(qx - gx)
    let hh = md(hh0 * hh0)
    let ii = 4 * hh
    let j = md(hh0 * ii)
    let rr = 2 * ( qy - gy )
    let v = md(gx * ii)
    let x3 = md(rr * rr - j - 2 * v)
    let y3 = md(rr * ( v - x3 ) - 2 * gy * j)
    let z3 = md(2 * hh0)
    let z3s = md(z3 * z3)
    if z3 != 0 && md(gqx * z3s - x3) == 0 && md(gqy * md(z3s * z3) - y3) == 0 {
      let u1 = integer_to_bytearray(True, 32, mod_integer(e * w, n))
      let u2 = integer_to_bytearray(True, 32, mod_integer(r * w, n))
      ladder(255, 0, 1, 0, u1, u2, qx, qy, gqx, gqy, r)
    } else {
      False
    }
  } else {
    False
  }
}
