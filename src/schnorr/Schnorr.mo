/// BIP340 Schnorr signature verification on secp256k1.
///
/// Verifies the signatures of Taproot key-path spends and of the
/// tapscript `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD`
/// opcodes with 32-byte keys. Only verification: no signing.
///
/// ```motoko name=import
/// import Schnorr "mo:bitcoin/schnorr/Schnorr";
/// ```

import Array "mo:core/Array";
import VarArray "mo:core/VarArray";
import { type Result } "mo:core/Types";

import Common "../Common";
import Hash "../Hash";
import Curves "../ec/Curves";
import Jacobi "../ec/Jacobi";

module {
  let curve = Curves.secp256k1;

  /// A BIP340 x-only public key, lifted to its point: `x` is the integer
  /// of the 32 key bytes and `y` the even one of its two y coordinates.
  /// Build it with `decodePublicKey`, which checks that the point is on
  /// the curve.
  public type PublicKey = { x : Nat; y : Nat };

  /// A BIP340 signature: `r` is the x coordinate of the nonce point R
  /// (`r < p`), and `s` the scalar (`s < n`). Build it with
  /// `decodeSignature`.
  public type Signature = { r : Nat; s : Nat };

  /// Decodes a 32-byte x-only public key (BIP340's `lift_x`).
  ///
  /// Never traps. Returns `#err(message)` when:
  /// - `bytes` isn't exactly 32 bytes — `"Public key must be 32 bytes."`,
  /// - x is not below the field prime p —
  ///   `"Public key is not a field element."`,
  /// - x^3 + 7 has no square root mod p, so no point has this x —
  ///   `"Public key is not on the curve."`.
  public func decodePublicKey(bytes : [Nat8]) : Result<PublicKey, Text> {
    if (bytes.size() != 32) return #err("Public key must be 32 bytes.");
    let x = Common.readBE256(bytes, 0);
    switch (liftX(x)) {
      case (?y) #ok({ x; y });
      case null {
        #err(if (x >= curve.p) "Public key is not a field element." else "Public key is not on the curve.");
      };
    };
  };

  /// Decodes a 64-byte signature `r || s`. A Taproot signature of 65
  /// bytes carries a sighash type in its last byte: remove that byte
  /// first.
  ///
  /// Never traps. Returns `#err(message)` when:
  /// - `bytes` isn't exactly 64 bytes — `"Signature must be 64 bytes."`,
  /// - r is not below the field prime p — `"Signature r is too large."`,
  /// - s is not below the curve order n — `"Signature s is too large."`.
  public func decodeSignature(bytes : [Nat8]) : Result<Signature, Text> {
    if (bytes.size() != 64) return #err("Signature must be 64 bytes.");
    let r = Common.readBE256(bytes, 0);
    let s = Common.readBE256(bytes, 32);
    if (r >= curve.p) return #err("Signature r is too large.");
    if (s >= curve.r) return #err("Signature s is too large.");
    #ok({ r; s });
  };

  /// Verifies a BIP340 signature of `message` under `publicKey`
  /// (BIP340's `Verify`).
  ///
  /// `message` is signed as it is: unlike `Ecdsa.verify`, it is not hashed
  /// with SHA-256 first. It can have any length; Bitcoin signs the 32-byte
  /// BIP341 signature hash.
  ///
  /// Computes e = H("BIP0340/challenge", r || x(P) || message) mod n and
  /// R = s·G − e·P, and returns `true` exactly when R is not infinity, its
  /// y coordinate is even and its x coordinate equals r. Rejects nothing
  /// else: for example s = 0 is decided by that check alone.
  ///
  /// Never traps. Returns `false` for r ≥ p or s ≥ n. `publicKey` is
  /// assumed to come from `decodePublicKey`, which checks that it is on
  /// the curve.
  public func verify(signature : Signature, publicKey : PublicKey, message : [Nat8]) : Bool {
    let { p; r = n } = curve;
    let { r; s } = signature;
    if (r >= p or s >= n) return false;
    let e = Common.readBE256(
      Hash.taggedHash([toBytes(r), toBytes(publicKey.x), message].flatten(), "BIP0340/challenge"),
      0,
    ) % n;
    // R = s·G + (n − e)·P; e = 0 gives the scalar 0.
    let point = Jacobi.fromNat(publicKey.x, publicKey.y, 1, curve);
    let sum = Jacobi.mulAdd(Jacobi.base(curve), s, point, (n - e) % n);
    let #point(x2, y2, z2, _) = sum else return false;
    if (z2.value == 0 or y2.value == 0) return false;
    // x(R) = X / Z²: compare X with r·Z² first, which needs no inversion.
    let zz = z2.sqr();
    if (not x2.isEqual(curve.Fp(r).mul(zz))) return false;
    // y(R) = Y / Z³ must be even.
    let zInverse = z2.inverse();
    y2.mul(zInverse.sqr()).mul(zInverse).value % 2 == 0;
  };

  /// Decodes `signature` (64 bytes) and `publicKey` (32 bytes) and verifies
  /// the signature of `message` with `verify`.
  ///
  /// Never traps. Returns `false` when either fails to decode, as well as
  /// for a signature that doesn't verify.
  public func verifyBytes(signature : [Nat8], publicKey : [Nat8], message : [Nat8]) : Bool {
    switch (decodeSignature(signature), decodePublicKey(publicKey)) {
      case (#ok(sig), #ok(key)) verify(sig, key, message);
      case _ false;
    };
  };

  // The even y with y² = x³ + 7, or null if x >= p or there is none.
  func liftX(x : Nat) : ?Nat {
    if (x >= curve.p) return null;
    let fx = curve.Fp(x);
    let c = fx.sqr().mul(fx).add(curve.Fp(curve.b));
    let y = c.sqrt();
    if (not y.sqr().isEqual(c)) return null;
    ?(if (y.value % 2 == 0) y.value else curve.p - y.value);
  };

  // The 32 big-endian bytes of value < 2^256.
  func toBytes(value : Nat) : [Nat8] {
    let bytes = VarArray.repeat<Nat8>(0, 32);
    Common.writeBE256(bytes, 0, value);
    bytes.toArray();
  };
};
