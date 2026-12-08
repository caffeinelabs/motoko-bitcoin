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

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import { type Result } "mo:core/Types";
import VarArray "mo:core/VarArray";

module {
  /// The Bech32 encoding variant to use.
  ///
  /// - `#BECH32`: Original Bech32 encoding (BIP173), used for segwit version 0.
  /// - `#BECH32M`: Bech32m encoding (BIP350), used for segwit version 1+.
  public type Encoding = {
    #BECH32;
    #BECH32M;
  };

  /// The result of a successful Bech32 decode operation.
  ///
  /// Contains the encoding type, the human-readable part (HRP), and the data
  /// payload as a byte array.
  // A decoded result contains Encoding type, human-readable part (HRP), and Data.
  public type DecodeResult = (Encoding, Text, [Nat8]);

  let CHAR_a : Nat8 = 0x61;
  let CHAR_A : Nat8 = 0x41;
  let CHAR_z : Nat8 = 0x7a;
  let CHAR_Z : Nat8 = 0x5a;
  let CHAR_1 : Nat8 = 0x31;
  // Code for '!'.
  let CHARS_LOWLIMIT : Nat8 = 0x21;
  // Code for '~'.
  let CHARS_HIGHLIMIT : Nat8 = 0x7e;

  // prettier-ignore
  let charset : [Nat8] = [
    0x71, 0x70, 0x7a, 0x72, 0x79, 0x39, 0x78, 0x38, 0x67, 0x66, 0x32, 0x74, 0x76, 0x64, 0x77,
    0x30, 0x73, 0x33, 0x6a, 0x6e, 0x35, 0x34, 0x6b, 0x68, 0x63, 0x65, 0x36, 0x6d, 0x75, 0x61,
    0x37, 0x6c
  ];

  // Mapping from ASCII to indices in charset for characters that exist in
  // charset. 255 is treated as a non-valid index.
  // prettier-ignore
  let reverseCharset : [Nat8] = [
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 15, 255, 10, 17, 21, 20, 26, 30,  7,  5, 255, 255, 255, 255,
    255, 255, 255, 29, 255, 24, 13, 25,  9,  8, 23, 255, 18, 22, 31, 27, 19,
    255, 1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, 255, 255, 255, 255, 255,
    255, 29, 255, 24, 13, 25,  9,  8, 23, 255, 18, 22, 31, 27, 19, 255, 1,  0,
    3, 16, 11, 28, 12, 14,  6,  4,  2, 255, 255, 255, 255, 255
  ];

  func arrayToText(arr : [var Nat8]) : Text {
    switch (arr.toBlob().decodeUtf8()) {
      case (?t) t;
      case null Runtime.trap("unreachable");
    };
  };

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
  // Encode input in Bech32 or a Bech32m.
  public func encode(hrp : Text, values : [Nat8], encoding : Encoding) : Text {
    // hrp | '1' | values | checksum. The hrp is non-empty lowercase ASCII
    // from '!' to '~'.
    let h = hrp.encodeUtf8();
    let hn = h.size();
    let n = values.size();
    assert hn > 0 and hn + 1 + n + 6 <= 90;
    let output = VarArray.repeat<Nat8>(0x31, hn + 1 + n + 6); // '1'
    let hn32 = hn.toNat32();
    var i : Nat32 = 0;
    while (i < hn32) {
      let b = h[i.toNat()];
      assert b >= 0x21 and b <= 0x7e and not (b >= 0x41 and b <= 0x5a);
      output[i.toNat()] := b;
      i +%= 1;
    };
    var c = hrpState(h);
    let n32 = n.toNat32();
    var o = (hn + 1).toNat32();
    i := 0;
    while (i < n32) {
      let v = values[i.toNat()];
      c := step(c, v);
      output[o.toNat()] := charset[v.toNat()];
      o +%= 1;
      i +%= 1;
    };
    // Six zero values, then the constant; the checksum is the 30 bits left,
    // from the top.
    i := 0;
    while (i < 6) {
      c := step(c, 0);
      i +%= 1;
    };
    c ^= encodingConstant(encoding);
    var shift : Nat32 = 30;
    while (shift > 0) {
      shift -%= 5;
      output[o.toNat()] := charset[((c >> shift) & 31).toNat()];
      o +%= 1;
    };
    arrayToText(output);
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
  /// - `"Failed to decode HRP."` — the HRP bytes are not valid UTF-8.
  // Decode given text as Bech32 or Bech32m.
  public func decode(input : Text) : Result<DecodeResult, Text> {
    // Locate the '1' separator.
    var separatorIndex : Nat = 0;
    var lowercase : Bool = false;
    var uppercase : Bool = false;
    let inputData : Blob = input.encodeUtf8();
    let n = inputData.size();

    let n32 = n.toNat32();
    var i : Nat32 = 0;
    while (i < n32) {
      let c : Nat8 = inputData[i.toNat()];
      if (c < CHARS_LOWLIMIT or c > CHARS_HIGHLIMIT) {
        return #err("Found unexpected character: " # c.toText());
      };
      if (c == CHAR_1) {
        separatorIndex := i.toNat();
      } else if (c >= CHAR_a and c <= CHAR_z) {
        lowercase := true;
      } else if (c >= CHAR_A and c <= CHAR_Z) {
        uppercase := true;
      };
      i +%= 1;
    };

    if (lowercase and uppercase) {
      return #err("Inconsistent character casing in HRP.");
    };

    // Ensure length is within bounds.
    if (n > 90 or separatorIndex == 0 or separatorIndex + 7 > n) {
      return #err("Bad separator position: " # (separatorIndex.toText()));
    };

    // Extract HRP
    let hrp = Array.tabulate<Nat8>(separatorIndex, func(j) = toLower(inputData[j])).toBlob();

    // The values, with the checksum over them; the last six, the checksum
    // itself, are not part of the output.
    let m : Nat = n - separatorIndex - 1;
    let output = VarArray.repeat<Nat8>(0, m - 6 : Nat);
    var error : ?Nat8 = null;
    var check = hrpState(hrp);
    let start = (separatorIndex + 1).toNat32();
    let valuesEnd = (n - 6 : Nat).toNat32();
    var j = start;
    while (j < n32) {
      let c = inputData[j.toNat()];
      let value = reverseCharset[c.toNat()];
      if (value == 255) error := ?c;
      check := step(check, value);
      if (j < valuesEnd) output[(j -% start).toNat()] := value;
      j +%= 1;
    };

    // Return parsing error
    switch (error) {
      case (?c) return #err("Invalid character found: " # c.toText());
      case null {};
    };

    let encodingType : Encoding = if (check == encodingConstant(#BECH32)) {
      #BECH32;
    } else if (check == encodingConstant(#BECH32M)) {
      #BECH32M;
    } else {
      return #err("Checksum verification failed.");
    };

    switch (hrp.decodeUtf8()) {
      case (?hrpText) #ok(encodingType, hrpText, output.toArray());
      case null #err("Failed to decode HRP.");
    };
  };

  // Constant value associated to the given encoding.
  func encodingConstant(encoding : Encoding) : Nat32 {
    switch (encoding) {
      case (#BECH32) {
        1;
      };
      case (#BECH32M) {
        0x2bc830a3;
      };
    };
  };

  // One step of BIP173's polymod: multiply state `c` by x and add `value`,
  // over GF(32) modulo the generator.
  func step(c : Nat32, value : Nat8) : Nat32 {
    let c0 = c >> 25;
    var r = ((c & 0x1ffffff) << 5) ^ value.toNat16().toNat32();
    if (c0 & 1 != 0) r ^= 0x3b6a57b2;
    if (c0 & 2 != 0) r ^= 0x26508e6d;
    if (c0 & 4 != 0) r ^= 0x1ea119fa;
    if (c0 & 8 != 0) r ^= 0x3d4233dd;
    if (c0 & 16 != 0) r ^= 0x2a1462b3;
    r;
  };

  // The polymod state after the expanded hrp `h` (BIP173's
  // `bech32_hrp_expand`: the high three bits of each character, a zero,
  // then the low five bits of each). "bc", "tb" and "bcrt" are constants.
  func hrpState(h : Blob) : Nat32 {
    let n = h.size();
    if (n == 2) {
      if (h[0] == 0x62 and h[1] == 0x63) return 0x2318043; // bc
      if (h[0] == 0x74 and h[1] == 0x62) return 0x2318282; // tb
    } else if (n == 4 and h == ("bcrt" : Blob)) return 0x1775e10d;
    var c : Nat32 = 1;
    let n32 = n.toNat32();
    var i : Nat32 = 0;
    while (i < n32) {
      c := step(c, h[i.toNat()] >> 5);
      i +%= 1;
    };
    c := step(c, 0);
    i := 0;
    while (i < n32) {
      c := step(c, h[i.toNat()] & 31);
      i +%= 1;
    };
    c;
  };

  // If input corresponds to code of uppercase character, return code of its
  // lowercase version.
  func toLower(c : Nat8) : Nat8 {
    if (c >= CHAR_A and c <= CHAR_Z) {
      c + 0x20;
    } else {
      c;
    };
  };

};
