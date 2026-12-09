/// Public key decoding and SEC1 conversion utilities.
///
/// ```motoko name=import
/// import Publickey "mo:bitcoin/ecdsa/Publickey";
/// ```

import { type Result } "mo:core/Types";

import Common "../Common";
import Affine "../ec/Affine";
import Curves "../ec/Curves";
import Types "Types";

module {
  type PublicKey = Types.PublicKey;
  type EncodedPublicKey = Types.EncodedPublicKey;

  /// Decodes a public key from encoded point or SEC1 bytes.
  ///
  /// Never traps. Returns `#err(message)` when:
  /// - the input is `#sec1` and `Affine.fromBytes` fails (size mismatch,
  ///   bad leading byte, or off-curve point) —
  ///   `"Could not deserialize data."`,
  /// - the decoded point is at infinity —
  ///   `"Can't create public key from point at infinity."`,
  /// - the input is `#point` and the point is not on its curve —
  ///   `"Point not on curve."`.
  ///
  /// `#sec1` input goes through `Affine.fromBytes`, which reduces `x` and `y`
  /// modulo p and so accepts coordinates of p or more, and doesn't accept
  /// Bitcoin's hybrid keys (prefix `0x06`/`0x07`). For a secp256k1 key from a
  /// Bitcoin script, use `decodeBitcoin`, which parses exactly as Bitcoin
  /// Core does.
  public func decode(pk : EncodedPublicKey) : Result<Types.PublicKey, Text> {
    switch (pk) {
      case (#point(point)) {
        fromPoint(point);
      };
      case (#sec1(data, curve)) {
        fromBytes(data, curve);
      };
    };
  };

  // Deserialize given data to public key. This supports compressed and
  // uncompressed SEC-1 formats.
  // Returns error result if deserialize fails or deserialized point is at
  // infinity.
  func fromBytes(data : [Nat8], curve : Curves.Curve) : Result<PublicKey, Text> {

    switch (Affine.fromBytes(data, curve)) {
      case (null) {
        #err("Could not deserialize data.");
      };
      case (?(point)) {
        fromPoint(point);
      };
    };
  };

  // Creates a PublicKey out of given point.
  // Returns error if point is at infinity or not on curve.
  func fromPoint(point : Affine.Point) : Result<PublicKey, Text> {
    switch (point) {
      case (#infinity(_)) {
        #err("Can't create public key from point at infinity.");
      };
      case (#point p) {
        if (Affine.isOnCurve(point)) {
          #ok({
            coords = {
              x = p.0;
              y = p.1;
            };
            curve = p.2;
          });
          // #ok(_PublicKey(p))
        } else {
          #err("Point not on curve.");
        };
      };
    };
  };

  /// Encodes a public key to compressed or uncompressed SEC1 form.
  ///
  /// `compressed = true` returns 33 bytes (`0x02`/`0x03` prefix + 32-byte x).
  /// `compressed = false` returns 65 bytes (`0x04` prefix + 32-byte x + 32-byte y).
  ///
  /// Never traps. The returned tuple pairs the SEC1 byte encoding with the
  /// curve the key belongs to.
  public func toSec1(
    pk : PublicKey,
    compressed : Bool,
  ) : Types.Sec1PublicKey {
    let point : Affine.Point = #point(pk.coords.x, pk.coords.y, pk.curve);
    (Affine.toBytes(point, compressed), pk.curve);
  };

  /// Decodes a secp256k1 public key exactly as Bitcoin Core's
  /// `CPubKey::Verify` takes it: Core's size rule (`CPubKey::GetLen`), then
  /// libsecp256k1's `secp256k1_ec_pubkey_parse`.
  ///
  /// Accepts 33 bytes with prefix `0x02`/`0x03` (compressed), and 65 bytes
  /// with prefix `0x04` (uncompressed) or `0x06`/`0x07` (hybrid: `0x06` for
  /// an even y, `0x07` for an odd one). Unlike `decode`, the coordinates
  /// must be below p rather than reduced.
  ///
  /// Never traps. Returns `#err(message)` when:
  /// - the prefix is none of the above — `"Invalid public key prefix."`,
  /// - the size doesn't match the prefix — `"Invalid public key size."`,
  /// - x or y is p or more — `"Coordinate is not a field element."`,
  /// - a hybrid prefix doesn't match the parity of y —
  ///   `"Hybrid prefix does not match y."`,
  /// - the point is not on the curve — `"Point not on curve."`.
  public func decodeBitcoin(bytes : [Nat8]) : Result<PublicKey, Text> {
    let curve = Curves.secp256k1;
    let size = bytes.size();
    if (size == 0) return #err("Invalid public key size.");
    let prefix = bytes[0];
    let expected = if (prefix == 0x02 or prefix == 0x03) 33 else if (
      prefix == 0x04 or prefix == 0x06 or prefix == 0x07
    ) 65 else return #err("Invalid public key prefix.");
    if (size != expected) return #err("Invalid public key size.");
    let x = Common.readBE256(bytes, 1);
    if (x >= curve.p) return #err("Coordinate is not a field element.");
    let fx = curve.Fp(x);
    // y^2 = x^3 + 7
    let c = fx.sqr().mul(fx).add(curve.Fp(curve.b));
    let y = if (size == 33) {
      let root = c.sqrt();
      if (not root.sqr().isEqual(c)) return #err("Point not on curve.");
      if ((root.value % 2 == 1) == (prefix == 0x03)) root else root.neg();
    } else {
      let y = Common.readBE256(bytes, 33);
      if (y >= curve.p) return #err("Coordinate is not a field element.");
      if (prefix != 0x04 and (y % 2 == 1) != (prefix == 0x07)) {
        return #err("Hybrid prefix does not match y.");
      };
      let fy = curve.Fp(y);
      if (not fy.sqr().isEqual(c)) return #err("Point not on curve.");
      fy;
    };
    #ok({ coords = { x = fx; y }; curve });
  };
};
