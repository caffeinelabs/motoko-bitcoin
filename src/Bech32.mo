/// Bech32 and Bech32m encoding and decoding.
///
/// Bech32 is a segwit address format defined in
/// [BIP173](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
/// Bech32m is a modification defined in
/// [BIP350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
/// used for native segwit version 1 (Taproot) and later addresses.
///
/// Import from the bitcoin package to use this module.
/// ```motoko name=import
/// import Bech32 "mo:bitcoin/Bech32";
/// ```

import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat8 "mo:core/Nat8";
import Text "mo:core/Text";
import { type Result } "mo:core/Types";
import VarArray "mo:core/VarArray";

import Internal "internal/Bech32";

module {
  /// The Bech32 encoding variant to use.
  ///
  /// - `#BECH32`: Original Bech32 encoding (BIP173), used for segwit version 0.
  /// - `#BECH32M`: Bech32m encoding (BIP350), used for segwit version 1+.
  public type Encoding = Internal.Encoding;

  /// The result of a successful Bech32 decode operation.
  ///
  /// Contains the encoding type, the human-readable part (HRP), and the data
  /// payload as a byte array.
  public type DecodeResult = (Encoding, Text, [Nat8]);

  /// Encodes data as a Bech32 or Bech32m string.
  ///
  /// `hrp` is the human-readable part (must be lowercase ASCII in the range
  /// `'!'`..`'~'` and non-empty). `values` is the data payload encoded as
  /// 5-bit groups (each value must be in `[0, 31]`). `encoding` selects
  /// between `#BECH32` (BIP173, segwit v0) and `#BECH32M` (BIP350,
  /// segwit v1+).
  ///
  /// Example:
  /// ```motoko include=import
  /// let encoded = Bech32.encode("bc", [0, 1, 2], #BECH32M);
  /// ```
  ///
  /// Traps if any of the following hold:
  /// - `hrp` is empty.
  /// - `hrp` contains a character outside the printable ASCII range
  ///   `'!'`..`'~'`, or contains an uppercase letter `'A'`..`'Z'`.
  /// - Any byte in `values` is greater than `31` (out-of-bounds index into
  ///   the Bech32 charset).
  /// - The encoded output would exceed the 90-character Bech32 limit.
  public func encode(hrp : Text, values : [Nat8], encoding : Encoding) : Text {
    // hrp | '1' | values | checksum.
    let h = hrp.encodeUtf8();
    let out = Internal.start(h, values.size());
    var c = Internal.hrpState(h);
    var o = (h.size() + 1).toNat32();
    let n = values.size().toNat32();
    var i : Nat32 = 0;
    while (i < n) {
      let v = values[i.toNat()];
      c := Internal.step(c, v);
      out[o.toNat()] := Internal.charset[v.toNat()];
      o +%= 1;
      i +%= 1;
    };
    Internal.finish(out, c, Internal.constant(encoding));
  };

  /// Decodes a Bech32 or Bech32m encoded string.
  ///
  /// Returns `#ok((encoding, hrp, data))` on success. The `hrp` in the
  /// result is normalized to lowercase and `data` is the 5-bit-group
  /// payload (excluding checksum).
  ///
  /// Example:
  /// ```motoko include=import
  /// let result = Bech32.decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  /// ```
  ///
  /// Never traps. Returns `#err(message)` for every malformed input. The
  /// distinct error categories are:
  /// - `"Found unexpected character: ..."` — `input` contains a byte
  ///   outside the printable ASCII range `'!'`..`'~'`.
  /// - `"Inconsistent character casing in HRP."` — `input` contains both
  ///   lowercase and uppercase alphabetic characters (forbidden by Bech32
  ///   standard).
  /// - `"Bad separator position: ..."` — the `'1'` separator is missing,
  ///   too close to the start, or leaves fewer than 6 checksum characters
  ///   at the end; or the total length exceeds 90 characters.
  /// - `"Invalid character found: ..."` — a character in the data section
  ///   is not part of the Bech32 charset.
  /// - `"Checksum verification failed."` — the polymod checksum (computed
  ///   for both BECH32 and BECH32M) does not match either variant.
  public func decode(input : Text) : Result<DecodeResult, Text> {
    let s = input.encodeUtf8();
    let hrp = switch (Internal.split(s)) {
      case (#ok h) h;
      case (#err msg) return #err(msg);
    };
    // The values, with the checksum over them; the last six, the checksum
    // itself, are not part of the output. The last invalid character is
    // the error.
    let n = s.size().toNat32();
    let first = hrp.size().toNat32() +% 1;
    let checksumStart = n -% 6;
    let output = VarArray.repeat<Nat8>(0, (checksumStart -% first).toNat());
    var invalid : ?Nat8 = null;
    var c = Internal.hrpState(hrp);
    var i = first;
    while (i < n) {
      let ch = s[i.toNat()];
      let v = Internal.reverseCharset[ch.toNat()];
      if (v == 255) invalid := ?ch;
      c := Internal.step(c, v);
      if (i < checksumStart) output[(i -% first).toNat()] := v;
      i +%= 1;
    };
    switch (Internal.verify(c, invalid)) {
      case (#ok encoding) #ok(encoding, Internal.ascii(hrp), output.toArray());
      case (#err msg) #err(msg);
    };
  };
};
