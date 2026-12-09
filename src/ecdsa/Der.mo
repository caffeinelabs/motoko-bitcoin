/// DER encoding and decoding for ECDSA signatures.
///
/// ```motoko name=import
/// import Der "mo:bitcoin/ecdsa/Der";
/// ```

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import { type Result; type Iter } "mo:core/Types";
import VarArray "mo:core/VarArray";

import ByteUtils "../ByteUtils";
import Common "../Common";
import Types "Types";

module {
  type DerSignature = Types.DerSignature;
  type Signature = Types.Signature;

  // Serialize signature to DER format:
  // 0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S]
  func _encodeSignature(r : [Nat8], s : [Nat8]) : DerSignature {
    // Specified value is serialized in big endian with all prefix zeroes
    // stripped, except if the most significant bit of the first non-zero byte
    // is set, then we prepend one zero so that the value is not interpreted as
    // negative.
    func preprocessData(data : [Nat8]) : [Nat8] {
      // Serialize value big endian to 32 byte array.
      let outputBuf = List.empty<Nat8>();

      for (i in Nat.range(0, data.size())) {
        // We are looking for the first non-zero byte.
        if (outputBuf.size() == 0) {
          // Check whether the current byte is a non-zero.
          if (data[i] != 0) {
            // Check whether the current byte has its msb set.
            if (data[i] >= 0x80) {
              // Msb is set, add zero to output buffer.
              outputBuf.add(0x00 : Nat8);
            };
            // Add the current byte.
            outputBuf.add(data[i]);
          };
        } else {
          // We already found the first non-zero byte and we're just copying
          // subequent bytes into the output buffer.
          outputBuf.add(data[i]);
        };
      };

      outputBuf.toArray();
    };

    let output = List.empty<Nat8>();
    let rData : [Nat8] = preprocessData(r);
    let sData : [Nat8] = preprocessData(s);

    // Add DER identifier.
    output.add(0x30 : Nat8);
    // Total size of everything that comes next, excluding sighash type.
    output.add(
      Nat8.fromIntWrap(
        // DER Sequence identifier: 0x02.
        1
        // Signature r component size.
        + 1
        // Signature r component.
        + rData.size()
        // DER Sequence identifier : 0x02.
        + 1
        // Signature s component size.
        + 1
        // Signature s component.
        + sData.size()
      )
    );
    // DER sequence identifier.
    output.add(0x02 : Nat8);
    // Signature r component size.
    output.add(Nat8.fromIntWrap(rData.size()));

    // Signature r component.
    for (i in rData.values()) {
      output.add(i);
    };

    // DER sequence identifier.
    output.add(0x02 : Nat8);
    // Signature s component size.
    output.add(Nat8.fromIntWrap(sData.size()));

    // Signature s component.
    for (i in sData.values()) {
      output.add(i);
    };

    output.toArray().toBlob();
  };

  /// Encodes a raw `(r || s)` 64-byte signature into DER.
  ///
  /// Traps when `signature.size() < 64` (out-of-bounds copy of the raw
  /// `r`/`s` bytes).
  // Accepts a Blob containing the concatenation of the 32-byte big endian
  // encodings of the two values r and s of the signature.
  // Outputs DER encoding of the signature:
  // 0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S]
  public func encodeSignature(signature : Blob) : DerSignature {
    let data : [Nat8] = signature.toArray();
    let rdata = VarArray.repeat<Nat8>(0, 32);
    let sdata = VarArray.repeat<Nat8>(0, 32);
    Common.copy(rdata, 0, data, 0, 32);
    Common.copy(sdata, 0, data, 32, 32);

    _encodeSignature(rdata.toArray(), sdata.toArray());
  };

  /// Decodes a DER-encoded ECDSA signature into `(r, s)`.
  ///
  /// Never traps. Returns `#err(message)` when the DER structure is
  /// malformed:
  /// - `"Could not parse signature."` — missing `0x30` SEQUENCE tag,
  ///   missing total length, missing `0x02` INTEGER tag for `r`, or
  ///   missing `r` length.
  /// - `"Could not parse r sequence."` — truncated `r` payload, missing
  ///   `0x02` INTEGER tag for `s`, or missing `s` length.
  /// - `"Could not parse s sequence."` — truncated `s` payload.
  /// - `"Invalid r size."` — `r` is empty or longer than 33 bytes.
  /// - `"Invalid s size."` — `s` is empty or longer than 33 bytes.
  /// - `"r value cannot be negative."` — the first byte of `r` has its
  ///   high bit set (DER would read it as negative).
  /// - `"s value cannot be negative."` — same for `s`.
  /// - `"r value has excess leading zeros."` — `r` starts with `0x00` that
  ///   isn't needed, so the encoding isn't minimal.
  /// - `"s value has excess leading zeros."` — same for `s`.
  /// - `"Invalid r size."`/`"Invalid s size."` also cover a 33-byte value
  ///   that doesn't start with `0x00`, which doesn't fit in 256 bits.
  /// - `"Wrong total length"` — declared total length does not match
  ///   `rLen + sLen + 4`.
  /// - `"Did not consume all data"` — trailing bytes after the declared
  ///   structure.
  // Decode signature in DER format.
  // 0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S]
  public func decodeSignature(signature : DerSignature) : Result<Signature, Text> {
    let data : Iter<Nat8> = signature.values();

    let (totalLen, rLen) = switch (
      ByteUtils.readOne(data),
      ByteUtils.readOne(data),
      ByteUtils.readOne(data),
      ByteUtils.readOne(data),
    ) {
      case (?(0x30), ?totalLen, ?(0x02), ?rLen) {
        (totalLen, rLen);
      };
      case _ {
        return #err("Could not parse signature.");
      };
    };

    let (rData, sLen) = switch (
      ByteUtils.read(data, rLen.toNat(), false),
      ByteUtils.readOne(data),
      ByteUtils.readOne(data),
    ) {
      case (?rData, ?(0x02), ?sLen) { (rData, sLen) };
      case _ {
        return #err("Could not parse r sequence.");
      };
    };

    let sData = switch (ByteUtils.read(data, sLen.toNat(), false)) {
      case (?sData) {
        sData;
      };
      case _ {
        return #err("Could not parse s sequence.");
      };
    };

    if (rData.size() == 0 or rData.size() > 33) {
      return #err("Invalid r size.");
    };

    if (sData.size() == 0 or sData.size() > 33) {
      return #err("Invalid s size.");
    };

    // Strict DER (as in BIP66): an INTEGER is minimally encoded and, for
    // r and s, not negative, so each signature has exactly one encoding.
    if (rData[0] >= 0x80) {
      return #err("r value cannot be negative.");
    };
    if (rData.size() > 1 and rData[0] == 0 and rData[1] < 0x80) {
      return #err("r value has excess leading zeros.");
    };
    // 33 bytes are valid only as 0x00 followed by a byte >= 0x80.
    if (rData.size() == 33 and rData[0] != 0) {
      return #err("Invalid r size.");
    };

    if (sData[0] >= 0x80) {
      return #err("s value cannot be negative.");
    };
    if (sData.size() > 1 and sData[0] == 0 and sData[1] < 0x80) {
      return #err("s value has excess leading zeros.");
    };
    // 33 bytes are valid only as 0x00 followed by a byte >= 0x80.
    if (sData.size() == 33 and sData[0] != 0) {
      return #err("Invalid s size.");
    };

    if (totalLen != (rLen + sLen + 4)) {
      return #err("Wrong total length");
    };

    switch (ByteUtils.readOne(data)) {
      case null {
        // Consumed all bytes.
      };
      case _ {
        return #err("Did not consume all data");
      };
    };

    let alignedRdata = if (rData.size() < 32) {
      // Align to 32 bytes.
      let aligned : [var Nat8] = VarArray.repeat<Nat8>(0, 32);
      for (i in Nat.range(0, Nat.min(rData.size(), 32))) {
        aligned[aligned.size() - 1 - i] := rData[rData.size() - 1 - i];
      };
      aligned.toArray();
    } else {
      rData;
    };

    let alignedSdata = if (sData.size() < 32) {
      // Align to 32 bytes.
      let aligned : [var Nat8] = VarArray.repeat<Nat8>(0, 32);
      for (i in Nat.range(0, Nat.min(sData.size(), 32))) {
        aligned[aligned.size() - 1 - i] := sData[sData.size() - 1 - i];
      };
      aligned.toArray();
    } else {
      sData;
    };

    let r = Common.readBE256(
      alignedRdata,
      if (alignedRdata.size() == 33) 1 else 0,
    );
    let s = Common.readBE256(
      alignedSdata,
      if (alignedSdata.size() == 33) 1 else 0,
    );

    return #ok({ r = r; s = s });
  };

  /// Decodes a DER signature the way Bitcoin Core's
  /// `ecdsa_signature_parse_der_lax` (pubkey.cpp) does, byte for byte. This
  /// is the parsing behind `CPubKey::Verify`, which consensus applies to
  /// scripts without BIP66's DERSIG rule.
  ///
  /// Unlike `decodeSignature`, it accepts long-form lengths, excess zero
  /// padding, negative integers and bytes after the second integer; the
  /// SEQUENCE length is skipped, not checked.
  ///
  /// Never traps. Returns `#err(message)` exactly where Core's parser fails:
  /// - `"Missing SEQUENCE tag."` — no `0x30` first, or nothing after it,
  /// - `"Invalid SEQUENCE length."` — a long-form length runs past the end,
  /// - `"Missing r INTEGER."`/`"Missing s INTEGER."` — no `0x02` tag, no
  ///   length after it, a long-form length that runs past the end or needs
  ///   4 bytes or more, or a value that runs past the end.
  ///
  /// Where Core's parser succeeds but `r` or `s` doesn't fit (more than 32
  /// bytes after its leading zeros, or at least the curve order of
  /// secp256k1), returns `#ok({ r = 0; s = 0 })`, as libsecp256k1 does: such
  /// a signature never verifies, and its `s` counts as low.
  public func decodeSignatureLax(signature : DerSignature) : Result<Signature, Text> {
    let len = signature.size();
    var pos = 0;
    if (pos == len or signature[pos] != 0x30) return #err("Missing SEQUENCE tag.");
    pos += 1;
    if (pos == len) return #err("Missing SEQUENCE tag.");
    var lenByte = signature[pos].toNat();
    pos += 1;
    if (lenByte >= 0x80) {
      lenByte := lenByte - 0x80 : Nat;
      if (pos + lenByte > len) return #err("Invalid SEQUENCE length.");
      pos += lenByte;
    };
    let ?(rPos, rLen) = laxInteger(signature, pos) else return #err("Missing r INTEGER.");
    let ?(sPos, sLen) = laxInteger(signature, rPos + rLen) else return #err("Missing s INTEGER.");
    let n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    switch (laxValue(signature, rPos, rLen), laxValue(signature, sPos, sLen)) {
      case (?r, ?s) if (r < n and s < n) return #ok({ r; s });
      case _ {};
    };
    #ok({ r = 0; s = 0 });
  };

  // The tag and length of an INTEGER at `at`, as Core's lax parser reads
  // them: (start of the value, its length), or null.
  func laxInteger(signature : Blob, at : Nat) : ?(Nat, Nat) {
    let len = signature.size();
    var pos = at;
    if (pos == len or signature[pos] != 0x02) return null;
    pos += 1;
    if (pos == len) return null;
    var lenByte = signature[pos].toNat();
    pos += 1;
    var valueLen = lenByte;
    if (lenByte >= 0x80) {
      lenByte := lenByte - 0x80 : Nat;
      if (pos + lenByte > len) return null;
      while (lenByte > 0 and signature[pos] == 0) {
        pos += 1;
        lenByte := lenByte - 1 : Nat;
      };
      if (lenByte >= 4) return null;
      valueLen := 0;
      while (lenByte > 0) {
        valueLen := valueLen * 256 + signature[pos].toNat();
        pos += 1;
        lenByte := lenByte - 1 : Nat;
      };
    };
    if (pos + valueLen > len) return null;
    ?(pos, valueLen);
  };

  // The big-endian value of the `l` bytes at `at`, leading zeros skipped;
  // null if more than 32 bytes remain.
  func laxValue(signature : Blob, at : Nat, l : Nat) : ?Nat {
    var pos = at;
    let end = at + l;
    while (pos < end and signature[pos] == 0) pos += 1;
    if (pos + 32 < end) return null;
    var value = 0;
    while (pos < end) {
      value := value * 256 + signature[pos].toNat();
      pos += 1;
    };
    ?value;
  };
};
