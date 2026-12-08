/// SegWit address encoding and decoding.
///
/// Implements conversion between witness programs and their Bech32/Bech32m
/// textual representation as defined in BIP173 and BIP350.
///
/// Import from the bitcoin package to use this module.
/// ```motoko name=import
/// import Segwit "mo:bitcoin/Segwit";
/// ```

import Nat "mo:core/Nat";
import Nat16 "mo:core/Nat16";
import Nat32 "mo:core/Nat32";
import Nat8 "mo:core/Nat8";
import Text "mo:core/Text";
import { type Result } "mo:core/Types";
import VarArray "mo:core/VarArray";

import Internal "internal/Bech32";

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
    // cut from the program. `Internal.start` traps where `Bech32.encode`
    // does. The checks above are those of `decode`, so the address is valid.
    let h = hrp.encodeUtf8();
    let out = Internal.start(h, 1 + (programSize * 8 + 4) / 5);
    var c = Internal.step(Internal.hrpState(h), version);
    out[h.size() + 1] := Internal.charset[version.toNat()];
    var o = (h.size() + 2).toNat32();
    // `acc` holds the program's bits not yet cut, `bits` of them; the last
    // group is padded with zeros.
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
        c := Internal.step(c, v);
        out[o.toNat()] := Internal.charset[v.toNat()];
        o +%= 1;
      };
      p +%= 1;
    };
    if (bits > 0) {
      let v = ((acc << (5 -% bits)) & 31).toNat16().toNat8();
      c := Internal.step(c, v);
      out[o.toNat()] := Internal.charset[v.toNat()];
    };
    #ok(Internal.finish(out, c, if (version == 0) Internal.constant(#BECH32) else Internal.constant(#BECH32M)));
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
    let hrp = switch (Internal.split(s)) {
      case (#ok h) h;
      case (#err msg) return #err(msg);
    };
    let n32 = s.size().toNat32();
    var c = Internal.hrpState(hrp);
    // The values: the version, then the program's groups of five bits,
    // taken eight at a time (the low `bits` of `acc` are left over), then
    // the checksum. The last invalid character is the error.
    let first = hrp.size().toNat32() +% 1;
    let m = n32 -% first -% 6; // the values before the checksum
    let convertedData = VarArray.repeat<Nat8>(0, if (m == 0) 0 else ((m -% 1) *% 5 / 8).toNat());
    var invalid : ?Nat8 = null;
    var version : Nat8 = 0;
    var acc : Nat32 = 0;
    var bits : Nat32 = 0;
    var o : Nat32 = 0;
    let checksumStart = n32 -% 6;
    var i = first;
    while (i < n32) {
      let ch = s[i.toNat()];
      let v = Internal.reverseCharset[ch.toNat()];
      if (v == 255) invalid := ?ch;
      c := Internal.step(c, v);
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
    let encoding = switch (Internal.verify(c, invalid)) {
      case (#ok e) e;
      case (#err msg) return #err(msg);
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

    #ok(Internal.ascii(hrp), { version; program = convertedData.toArray() });
  };
};
