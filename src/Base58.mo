/// Base58 encoding and decoding for binary data.
///
/// Base58 is a binary-to-text encoding used in Bitcoin to encode addresses
/// and other data. It uses 58 alphanumeric characters, excluding visually
/// ambiguous characters such as `0`, `I`, `O`, and `l`.
///
/// Import from the bitcoin package to use this module.
/// ```motoko name=import
/// import Base58 "mo:bitcoin/Base58";
/// ```

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Nat8 "mo:core/Nat8";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

module {
  // All alphanumeric characters except for "0", "I", "O", and "l".
  // prettier-ignore
  private let base58Alphabet : [Nat8] = [
    49, 50, 51, 52, 53, 54, 55, 56, 57, 65, 66, 67, 68, 69, 70, 71,
    72, 74, 75, 76, 77, 78, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90,
    97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 109, 110, 111, 112, 113, 114,
    115, 116, 117, 118, 119, 120, 121, 122
  ];

  // prettier-ignore
  private let mapBase58 : [Nat64] = [
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255, 255, 0,
    1, 2, 3, 4, 5, 6, 7, 8,255,255,255,255,255,255, 255, 9,10,11,12,13,14,15,
    16,255,17,18,19,20,21,255, 22,23,24,25,26,27,28,29,
    30,31,32,255,255,255,255,255, 255,33,34,35,36,37,38,39,
    40,41,42,43,255,44,45,46, 47,48,49,50,51,52,53,54,
    55,56,57,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,
  ];

  func arrayToText(arr : [var Nat8]) : Text {
    switch (arr.toBlob().decodeUtf8()) {
      case (?t) t;
      case null Runtime.trap("unreachable");
    };
  };

  /// Returns `true` if `input` consists entirely of characters from the
  /// Base58 alphabet (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`),
  /// optionally surrounded by leading and/or trailing ASCII spaces (`0x20`).
  ///
  /// The empty string and a string of only spaces both return `true`
  /// (consistent with `decode`, which accepts these as the encoding of the
  /// empty byte array).
  ///
  /// Embedded spaces (between Base58 characters) and any character outside
  /// the alphabet (e.g. `'0'`, `'O'`, `'I'`, `'l'`, non-ASCII bytes) cause
  /// this function to return `false`.
  ///
  /// Example:
  /// ```motoko include=import
  /// let ok = Base58.isBase58Alphabet("1AGNa15ZQXAZUgFiqJ2i7Z2DPU2J6hW62i");
  /// ```
  ///
  /// Never traps.
  public func isBase58Alphabet(input : Text) : Bool {
    let bytes : Blob = input.encodeUtf8();
    let size = bytes.size();
    var pos : Nat = 0;

    // Skip leading spaces.
    while (pos < size and bytes[pos] == 0x20) {
      pos += 1;
    };

    // Find end of payload (before trailing spaces).
    var endPos = size;
    while (endPos > pos and bytes[endPos - 1] == 0x20) {
      endPos -= 1;
    };

    // All bytes in [pos, endPos) must map to a Base58 alphabet index.
    while (pos < endPos) {
      if (mapBase58[bytes[pos].toNat()] == 255) {
        return false;
      };
      pos += 1;
    };

    true;
  };

  /// Decodes a Base58-encoded string to a byte array, returning `null`
  /// instead of trapping when the input contains a character outside the
  /// Base58 alphabet.
  ///
  /// Leading `'1'` characters in the input are preserved as leading zero bytes
  /// in the output. Leading and trailing spaces are ignored.
  ///
  /// Example:
  /// ```motoko include=import
  /// let result = Base58.decodeOpt("1AGNa15ZQXAZUgFiqJ2i7Z2DPU2J6hW62i");
  /// ```
  ///
  /// Returns `null` if the input contains any byte that is not a leading
  /// space, a trailing space, or a character in the Base58 alphabet
  /// (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`). In
  /// particular, spaces embedded inside the payload, ASCII characters such
  /// as `'0'`, `'O'`, `'I'`, `'l'`, and any non-ASCII byte. Never traps.
  public func decodeOpt(input_ : Text) : ?[Nat8] {
    let input : Blob = input_.encodeUtf8();
    let inputSize = input.size();
    var pos : Nat = 0;

    // Skip leading spaces.
    while (pos < inputSize and input[pos] == 0x20) {
      pos += 1;
    };

    // Skip and count leading '1's.
    let startPos = pos;
    while (pos < inputSize and input[pos] == 0x31) {
      pos += 1;
    };
    let zeroes : Nat = pos - startPos;

    // Find end of base58 payload (before trailing spaces).
    var endPos = inputSize;
    while (endPos > pos and input[endPos - 1] == 0x20) {
      endPos -= 1;
    };
    let digitCount : Nat = endPos - pos;

    // The number in limbs of 32 bits, most significant first, and up to
    // five digits at a time: b256 = b256 * 58^5 + v. A limb times 58^5 plus
    // a carry fits in 64 bits. The first chunk takes the 1 to 5 digits over
    // a multiple of 5; the number is still 0 then, so the scale is moot.
    // log(58)/log(256) ≈ 733/1000.
    let size : Nat = (digitCount * 733 / 1000 + 1) / 4 + 1;
    let limbs = VarArray.repeat<Nat64>(0, size);
    var length : Nat = 0; // the limbs in use, at the end
    var next = pos + (digitCount + 4) % 5 + 1;
    while (pos < endPos) {
      var carry : Nat64 = 0;
      if (next == pos + 5) {
        let d0 = mapBase58[input[pos].toNat()];
        let d1 = mapBase58[input[pos + 1].toNat()];
        let d2 = mapBase58[input[pos + 2].toNat()];
        let d3 = mapBase58[input[pos + 3].toNat()];
        let d4 = mapBase58[input[pos + 4].toNat()];
        // A digit is under 58, so only 255 sets 64 or more.
        if ((d0 | d1 | d2 | d3 | d4) >= 64) return null;
        carry := (((d0 *% 58 +% d1) *% 58 +% d2) *% 58 +% d3) *% 58 +% d4;
        pos += 5;
      } else while (pos < next) {
        let d = mapBase58[input[pos].toNat()];
        if (d == 255) return null;
        carry := carry *% 58 +% d;
        pos += 1;
      };
      next += 5;
      let first = size - length : Nat;
      var j = size;
      while (j > first) {
        j -= 1;
        carry +%= limbs[j] *% 656_356_768;
        limbs[j] := carry & 0xffff_ffff;
        carry >>= 32;
      };
      while (carry != 0) {
        j -= 1;
        limbs[j] := carry & 0xffff_ffff;
        carry >>= 32;
      };
      length := size - j : Nat;
    };

    // The bytes: the top limb's without its leading zeros, then four for
    // each of the others.
    var top = if (length == 0) 0 : Nat64 else limbs[size - length];
    var lead = 0;
    while (top != 0) {
      lead += 1;
      top >>= 8;
    };
    let total = if (length == 0) zeroes else zeroes + lead + 4 * (length - 1 : Nat);
    let first = size - length : Nat;
    ?Array.tabulate<Nat8>(
      total,
      func(i) {
        if (i < zeroes) return 0x00;
        // Pad the top limb to four bytes; then byte m is in limb m / 4.
        let m = (i + 4 - lead - zeroes : Nat).toNat32();
        (limbs[first + (m >> 2).toNat()] >> ((3 - (m & 3)) << 3).toNat64() & 0xff).toNat8();
      },
    );
  };

  /// Decodes a Base58-encoded string to a byte array.
  ///
  /// Like `decodeOpt`, but traps where `decodeOpt` returns `null`, that is if
  /// the input contains a character outside the Base58 alphabet. For input a
  /// user supplies, use `decodeOpt`.
  ///
  /// Example:
  /// ```motoko include=import
  /// let bytes = Base58.decode("1AGNa15ZQXAZUgFiqJ2i7Z2DPU2J6hW62i");
  /// ```
  public func decode(input : Text) : [Nat8] {
    switch (decodeOpt(input)) {
      case (?bytes) bytes;
      case null Runtime.trap("Base58.decode: character outside the Base58 alphabet");
    };
  };

  /// Encodes a byte array as a Base58 string.
  ///
  /// Leading zero bytes in the input are preserved as leading `'1'` characters
  /// in the output.
  ///
  /// Example:
  /// ```motoko include=import
  /// let encoded = Base58.encode([0x00, 0x01, 0x02]);
  /// ```
  ///
  /// Never traps. Accepts any byte array, including the empty array.
  public func encode(input : [Nat8]) : Text {
    let inputSize = input.size();
    var pos : Nat = 0;

    // Skip & count leading zeroes.
    while (pos < inputSize and input[pos] == 0) {
      pos += 1;
    };
    let zeroes : Nat = pos;

    // The number in limbs of five base-58 digits (under 58^5), most
    // significant first, and up to four bytes at a time: b58 = b58 * 2^32 + v.
    // A limb times 2^32 plus a carry fits in 64 bits. The first chunk takes
    // the 1 to 4 bytes over a multiple of 4; the number is still 0 then, so
    // the scale is moot. log(256) / log(58), rounded up.
    let bytesCount : Nat = inputSize - pos;
    let size : Nat = (bytesCount * 138 / 100 + 1) / 5 + 1;
    let limbs = VarArray.repeat<Nat64>(0, size);
    var length : Nat = 0; // the limbs in use, at the end
    var next = pos + (bytesCount + 3) % 4 + 1;
    while (pos < inputSize) {
      var carry : Nat64 = 0;
      while (pos < next) {
        carry := carry << 8 | input[pos].toNat64();
        pos += 1;
      };
      next += 4;
      let first = size - length : Nat;
      var j = size;
      while (j > first or carry != 0) {
        j -= 1;
        carry +%= limbs[j] << 32;
        let q = carry / 656_356_768;
        limbs[j] := carry -% q *% 656_356_768;
        carry := q;
      };
      length := size - j : Nat;
    };

    // The digits: the top limb's without its leading zeros, then five for
    // each of the others.
    var top = if (length == 0) 0 : Nat64 else limbs[size - length];
    var lead = 0;
    while (top != 0) {
      lead += 1;
      top /= 58;
    };
    let total = if (length == 0) zeroes else zeroes + lead + 5 * (length - 1 : Nat);
    let first = size - length : Nat;
    let digits = VarArray.repeat<Nat8>(0x31, total); // '1'
    var o = total;
    var j = size;
    while (o > zeroes) {
      j -= 1;
      var limb = limbs[j];
      var d = if (j == first) lead else 5;
      while (d > 0) {
        d -= 1;
        o -= 1;
        digits[o] := base58Alphabet[(limb % 58).toNat()];
        limb /= 58;
      };
    };
    arrayToText(digits);
  };
};
