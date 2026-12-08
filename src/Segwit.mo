/// SegWit address encoding and decoding.
///
/// Implements conversion between witness programs and their Bech32/Bech32m
/// textual representation as defined in BIP173 and BIP350.
///
/// Import from the bitcoin package to use this module.
/// ```motoko name=import
/// import Segwit "mo:bitcoin/Segwit";
/// ```

import Array "mo:core/Array";
import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import { type Result } "mo:core/Types";
import VarArray "mo:core/VarArray";

import Bech32 "Bech32";

module {

  /// A SegWit witness program.
  ///
  /// `version` is the witness version in `0..16` (`0` for P2WPKH/P2WSH,
  /// `1` for P2TR, etc.).
  /// `program` is the witness program bytes. Its length must be 2..40
  /// bytes; for `version = 0` it must be exactly 20 (P2WPKH) or 32 bytes
  /// (P2WSH).
  public type WitnessProgram = {
    version : Nat8;
    program : [Nat8];
  };

  /// Encodes a witness program as a SegWit address.
  ///
  /// `hrp` is the human-readable prefix that identifies the network
  /// (`"bc"` for mainnet, `"tb"` for testnet, `"bcrt"` for regtest).
  /// Uses Bech32 for witness version 0 and Bech32m for witness version >= 1.
  ///
  /// Example:
  /// ```motoko include=import
  /// let result = Segwit.encode("bc", {
  ///   version = 0;
  ///   program = [
  ///     0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94,
  ///     0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
  ///   ];
  /// });
  /// ```
  ///
  /// Returns `#err(message)` when the witness version is above 16, the
  /// program is shorter than 2 or longer than 40 bytes, or a version 0
  /// program isn't 20 or 32 bytes.
  ///
  /// Traps if `hrp` is empty, contains characters outside `'!'`..`'~'`,
  /// contains uppercase letters, or if the resulting Bech32 string would
  /// exceed 90 characters — these are inherited from `Bech32.encode`.
  public func encode(hrp : Text, { version; program } : WitnessProgram) : Result<Text, Text> {

    if (version > 16) {
      return #err("Invalid witness version.");
    };

    let programSize = program.size();
    if (programSize < 2 or programSize > 40) {
      return #err("Wrong output size.");
    };

    if (version == 0 and programSize != 20 and programSize != 32) {
      return #err("Program size does not match witness version.");
    };

    // hrp | '1' | version | program in 5-bit groups | checksum, in one
    // pass: each group is written and stepped into the checksum as it is
    // cut from the program. The hrp checks and the length limit are those
    // of `Bech32.encode`, which traps on the same inputs.
    let h = hrp.encodeUtf8();
    let hn = h.size();
    let n = hn + 2 + (programSize * 8 + 4) / 5;
    assert hn > 0 and n + 6 <= 90;
    let out = VarArray.repeat<Nat8>(0x31, n + 6); // '1'
    let hn32 = hn.toNat32();
    var i : Nat32 = 0;
    while (i < hn32) {
      let b = h[i.toNat()];
      assert b >= 0x21 and b <= 0x7e and not (b >= 0x41 and b <= 0x5a);
      out[i.toNat()] := b;
      i +%= 1;
    };
    var c = hrpState(h);
    c := step(c, version);
    out[hn + 1] := charset[version.toNat()];
    var o = (hn + 2).toNat32();
    // `acc` holds the program's bits not yet cut, `bits` of them.
    var acc : Nat32 = 0;
    var bits : Nat32 = 0;
    let ps = programSize.toNat32();
    var p : Nat32 = 0;
    while (p < ps) {
      acc := (acc << 8) | program[p.toNat()].toNat16().toNat32();
      bits +%= 8;
      while (bits >= 5) {
        bits -%= 5;
        let v = ((acc >> bits) & 31).toNat16().toNat8();
        c := step(c, v);
        out[o.toNat()] := charset[v.toNat()];
        o +%= 1;
      };
      p +%= 1;
    };
    if (bits > 0) {
      let v = ((acc << (5 -% bits)) & 31).toNat16().toNat8();
      c := step(c, v);
      out[o.toNat()] := charset[v.toNat()];
      o +%= 1;
    };
    // Six zero groups, then the constant of the encoding: Bech32 for
    // version 0, Bech32m for the others. The checksum is the 30 bits left.
    i := 0;
    while (i < 6) {
      c := step(c, 0);
      i +%= 1;
    };
    c ^= if (version == 0) 1 else 0x2bc830a3;
    var shift : Nat32 = 30;
    while (shift > 0) {
      shift -%= 5;
      out[o.toNat()] := charset[((c >> shift) & 31).toNat()];
      o +%= 1;
    };
    // The checks above are those of `decode`, so the address is valid.
    #ok(arrayToText(out));
  };

  /// Decodes a SegWit address into `(hrp, witnessProgram)`.
  ///
  /// Validates witness version, witness program length, and Bech32/Bech32m
  /// compatibility with the witness version.
  ///
  /// Example:
  /// ```motoko include=import
  /// let decoded = Segwit.decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  /// ```
  ///
  /// Never traps. Returns `#err(message)` with one of:
  /// - any error from `Bech32.decode` (invalid character, mixed casing,
  ///   bad separator, bad checksum, invalid HRP),
  /// - `"Invalid data length."` — the 5-bit-group payload is empty or
  ///   exceeds 65 groups,
  /// - `"Invalid witness version."` — the first group is `> 16`,
  /// - `"Wrong output size."` — the converted program is shorter than
  ///   2 or longer than 40 bytes,
  /// - `"Program size does not match witness version."` — a v0 program
  ///   that is not exactly 20 or 32 bytes,
  /// - `"Encoding does not match witness version."` — v0 with Bech32m
  ///   or v1+ with Bech32,
  /// - any error from the bit-group conversion (e.g. invalid padding).
  public func decode(address : Text) : Result<(Text, WitnessProgram), Text> {
    // `Bech32.decode` and the regrouping of the values after the version
    // into bytes, in one pass over the address. The errors and their order
    // are those of `Bech32.decode`, then of the checks below.
    let s = address.encodeUtf8();
    let n = s.size();
    let n32 = n.toNat32();
    var sep : Nat32 = 0;
    var lowercase = false;
    var uppercase = false;
    var i : Nat32 = 0;
    while (i < n32) {
      let c = s[i.toNat()];
      if (c < 0x21 or c > 0x7e) {
        return #err("Found unexpected character: " # c.toText());
      };
      if (c == 0x31) sep := i else if (c >= 0x61 and c <= 0x7a) lowercase := true else if (c >= 0x41 and c <= 0x5a) uppercase := true;
      i +%= 1;
    };
    if (lowercase and uppercase) {
      return #err("Inconsistent character casing in HRP.");
    };
    if (n > 90 or sep == 0 or sep +% 7 > n32) {
      return #err("Bad separator position: " # sep.toNat().toText());
    };
    // The hrp in lowercase, and the checksum over its expansion.
    let hrpBytes = VarArray.repeat<Nat8>(0, sep.toNat());
    i := 0;
    while (i < sep) {
      let b = s[i.toNat()];
      hrpBytes[i.toNat()] := if (b >= 0x41 and b <= 0x5a) b + 0x20 else b;
      i +%= 1;
    };
    let hrp = hrpBytes.toBlob();
    var c = hrpState(hrp);
    // The values: the version, then the program's groups of five bits,
    // taken eight at a time (the low `bits` of `acc` are left over), then
    // the checksum. The last invalid character is the error.
    let m = n32 -% sep -% 7; // the values before the checksum
    let convertedData = VarArray.repeat<Nat8>(0, if (m == 0) 0 else ((m -% 1) *% 5 / 8).toNat());
    var error : ?Nat8 = null;
    var version : Nat8 = 0;
    var acc : Nat32 = 0;
    var bits : Nat32 = 0;
    var o : Nat32 = 0;
    let first = sep +% 1;
    let checksumStart = n32 -% 6;
    i := first;
    while (i < n32) {
      let ch = s[i.toNat()];
      let v = reverseCharset[ch.toNat()];
      if (v == 255) error := ?ch;
      c := step(c, v);
      if (i == first) version := v else if (i < checksumStart) {
        acc := (acc << 5) | (v & 31).toNat16().toNat32();
        bits +%= 5;
        if (bits >= 8) {
          bits -%= 8;
          convertedData[o.toNat()] := ((acc >> bits) & 0xff).toNat16().toNat8();
          o +%= 1;
        };
      };
      i +%= 1;
    };
    switch (error) {
      case (?ch) return #err("Invalid character found: " # ch.toText());
      case null {};
    };
    let encoding : Bech32.Encoding = if (c == 1) #BECH32 else if (c == 0x2bc830a3) #BECH32M else {
      return #err("Checksum verification failed.");
    };

    if (m == 0 or m > 65) {
      return #err("Invalid data length.");
    };

    if (version > 16) {
      return #err("Invalid witness version.");
    };

    if (bits >= 5 or (acc << (8 -% bits)) & 0xff != 0) {
      return #err("Invalid Padding");
    };

    let convertedDataSize : Nat = convertedData.size();

    if (convertedDataSize < 2 or convertedDataSize > 40) {
      return #err("Wrong output size.");
    };

    if (
      version == 0 and convertedDataSize != 20 and convertedDataSize != 32
    ) {
      return #err("Program size does not match witness version.");
    };

    if (
      version == 0 and encoding != #BECH32 or
      version != 0 and encoding != #BECH32M
    ) {
      return #err("Encoding does not match witness version.");
    };

    let ?hrpText = hrp.decodeUtf8() else Runtime.trap("unreachable");
    #ok(hrpText, { version; program = convertedData.toArray() });
  };

  // prettier-ignore
  let charset : [Nat8] = [
    0x71, 0x70, 0x7a, 0x72, 0x79, 0x39, 0x78, 0x38, 0x67, 0x66, 0x32, 0x74, 0x76, 0x64, 0x77,
    0x30, 0x73, 0x33, 0x6a, 0x6e, 0x35, 0x34, 0x6b, 0x68, 0x63, 0x65, 0x36, 0x6d, 0x75, 0x61,
    0x37, 0x6c
  ];

  // The charset's value of each ASCII character, either case; 255 if it
  // isn't in the charset.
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

  // One step of BIP173's polymod, as in `Bech32`.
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
  // `bech32_hrp_expand`), as in `Bech32`. "bc", "tb" and "bcrt" are
  // constants.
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

  func arrayToText(arr : [var Nat8]) : Text {
    switch (arr.toBlob().decodeUtf8()) {
      case (?t) t;
      case null Runtime.trap("unreachable");
    };
  };
};
