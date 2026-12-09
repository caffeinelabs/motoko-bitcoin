/// ECDSA signature verification utilities.
///
/// ```motoko name=import
/// import Ecdsa "mo:bitcoin/ecdsa/Ecdsa";
/// ```

import Blob "mo:core/Blob";

import Sha256 "mo:sha2/Sha256";

import Common "../Common";
import Fp "../ec/Fp";
import Jacobi "../ec/Jacobi";
import Der "Der";
import Publickey "Publickey";
import Types "Types";

module {
  /// ECDSA signature type re-export.
  public type Signature = Types.Signature;
  /// ECDSA public key type re-export.
  public type PublicKey = Types.PublicKey;

  // Verify ECDSA signature using SHA256 as a hash function.
  /// Verifies an ECDSA signature for `message` using SHA-256 prehashing.
  ///
  /// Never traps. Returns `false` when:
  /// - `signature.r == 0` or `signature.s == 0`,
  /// - `signature.r >= curve.r` or `signature.s >= curve.r`,
  /// - the recovered point is at infinity, or its `x` coordinate (mod
  ///   `curve.r`) does not equal `signature.r`.
  ///
  /// Returns `true` only when the signature is valid for `message` under
  /// `publicKey`. The `publicKey` is assumed to have been validated by
  /// `Publickey.decode` (on-curve, not at infinity).
  ///
  /// Accepts both `s` and `curve.r - s`: ECDSA signatures are malleable, and
  /// this function doesn't enforce the low-S form of Bitcoin's standardness
  /// rules (BIP 62, BIP 146). Callers that need non-malleable signatures, as
  /// libsecp256k1's `secp256k1_ecdsa_verify` requires, must also reject
  /// `signature.s > curve.r / 2`.
  public func verify(
    signature : Signature,
    publicKey : PublicKey,
    message : [Nat8],
  ) : Bool {
    verifyHash(signature, publicKey, Sha256.fromArray(#sha256, message).toArray());
  };

  /// Verifies an ECDSA signature of the 32-byte digest `hash`, as `verify`
  /// does for its SHA-256 hash of the message, but without hashing:
  /// e = int(hash) mod n. Bitcoin signs its 32-byte signature hash this way.
  ///
  /// Never traps. Returns `false` when `hash` isn't 32 bytes, as well as in
  /// the cases of `verify`. Like `verify`, it accepts a high `s`: Bitcoin
  /// Core normalizes `s` before verifying, and its LOW_S rule is a script
  /// flag, not part of the signature check.
  public func verifyHash(
    signature : Signature,
    publicKey : PublicKey,
    hash : [Nat8],
  ) : Bool {
    if (hash.size() != 32) return false;

    let (x, y, curve) = (
      publicKey.coords.x,
      publicKey.coords.y,
      publicKey.curve,
    );

    if (
      signature.r == 0 or signature.s == 0 or
      signature.r >= curve.r or signature.s >= curve.r
    ) {
      return false;
    };

    let (r, s) : (Fp.Fp, Fp.Fp) = (Fp.Fp(signature.r, curve.r), Fp.Fp(signature.s, curve.r));
    let h : Fp.Fp = Fp.Fp(Common.readBE256(hash, 0), curve.r);

    let sInverse : Fp.Fp = s.inverse();
    let a : Fp.Fp = h.mul(sInverse);
    let b : Fp.Fp = r.mul(sInverse);

    let sum = Jacobi.mulAdd(
      Jacobi.base(curve),
      a.value,
      Jacobi.fromAffine(#point(x, y, curve)),
      b.value,
    );
    if (Jacobi.isInfinity(sum)) {
      return false;
    };
    let #point(x2, _, z2, _) = sum else return false;

    // The signature is valid iff x mod n == r for the affine x = X / Z^2 of
    // the sum. Only if n < p < 2n (as on secp256k1) does that mean x == r, or
    // x == r + n when r + n < p, so that X can be compared with r * Z^2
    // without inverting Z. Other curves convert to affine.
    if (not (curve.r < curve.p and curve.p < 2 * curve.r)) {
      return switch (Jacobi.toAffine(sum)) {
        case (#point(xAffine, _, _)) r.isEqual(Fp.Fp(xAffine.value, curve.r));
        case (#infinity(_)) false;
      };
    };
    let zz = z2.sqr();
    if (x2.isEqual(curve.Fp(signature.r).mul(zz))) {
      return true;
    };
    let rPlusN = signature.r + curve.r;
    rPlusN < curve.p and x2.isEqual(curve.Fp(rPlusN).mul(zz));
  };

  /// Verifies a Bitcoin ECDSA signature exactly as Bitcoin Core's
  /// `CPubKey::Verify(hash, signature)` does, in one call: `publicKey` is
  /// decoded with `Publickey.decodeBitcoin`, `signature` (DER, without the
  /// sighash type byte) with `Der.decodeSignatureLax`, and the signature is
  /// verified with `verifyHash` against `hash`, the 32-byte signature hash.
  /// The ECDSA counterpart of `Schnorr.verifyBytes`.
  ///
  /// Never traps. Returns `false` when the key or signature doesn't decode,
  /// `hash` isn't 32 bytes, or the signature doesn't verify. A high `s` is
  /// accepted, as in Core: enforcing LOW_S is up to the script interpreter.
  public func verifyBitcoin(
    signature : Types.DerSignature,
    publicKey : [Nat8],
    hash : [Nat8],
  ) : Bool {
    switch (Publickey.decodeBitcoin(publicKey), Der.decodeSignatureLax(signature)) {
      case (#ok(key), #ok(sig)) verifyHash(sig, key, hash);
      case _ false;
    };
  };
};
