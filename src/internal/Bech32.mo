/// Internal helpers shared by `Bech32` and `Segwit`. Not part of the public
/// API: it may change in any release without notice.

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
  public type Encoding = {
    #BECH32;
    #BECH32M;
  };

  // The character of each 5-bit value.
  // prettier-ignore
  public let charset : [Nat8] = [
    0x71, 0x70, 0x7a, 0x72, 0x79, 0x39, 0x78, 0x38, 0x67, 0x66, 0x32, 0x74, 0x76, 0x64, 0x77,
    0x30, 0x73, 0x33, 0x6a, 0x6e, 0x35, 0x34, 0x6b, 0x68, 0x63, 0x65, 0x36, 0x6d, 0x75, 0x61,
    0x37, 0x6c
  ];

  // The 5-bit value of each ASCII character, either case; 255 if it isn't
  // in the charset.
  // prettier-ignore
  public let reverseCharset : [Nat8] = [
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 15, 255, 10, 17, 21, 20, 26, 30,  7,  5, 255, 255, 255, 255,
    255, 255, 255, 29, 255, 24, 13, 25,  9,  8, 23, 255, 18, 22, 31, 27, 19,
    255, 1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, 255, 255, 255, 255, 255,
    255, 29, 255, 24, 13, 25,  9,  8, 23, 255, 18, 22, 31, 27, 19, 255, 1,  0,
    3, 16, 11, 28, 12, 14,  6,  4,  2, 255, 255, 255, 255, 255
  ];

  // The constant the checksum leaves for `encoding` (BIP350).
  public func constant(encoding : Encoding) : Nat32 {
    switch (encoding) {
      case (#BECH32) 1;
      case (#BECH32M) 0x2bc830a3;
    };
  };

  // One step of BIP173's polymod: multiply state `c` by x and add `value`,
  // over GF(32) modulo the generator.
  public func step(c : Nat32, value : Nat8) : Nat32 {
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
  public func hrpState(h : Blob) : Nat32 {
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

  // The output for hrp `h` and `values` 5-bit values: `h`, the separator
  // '1', then room for the values and the checksum. Traps unless `h` is
  // non-empty lowercase ASCII from '!' to '~' and the whole fits in 90
  // characters.
  public func start(h : Blob, values : Nat) : [var Nat8] {
    let hn = h.size();
    assert hn > 0 and hn + 1 + values + 6 <= 90;
    let out = VarArray.repeat<Nat8>(0x31, hn + 1 + values + 6); // '1'
    let hn32 = hn.toNat32();
    var i : Nat32 = 0;
    while (i < hn32) {
      let b = h[i.toNat()];
      assert b >= 0x21 and b <= 0x7e and not (b >= 0x41 and b <= 0x5a);
      out[i.toNat()] := b;
      i +%= 1;
    };
    out;
  };

  // The checksum of state `c` after the values, for the encoding's
  // `constant`, into the last six characters of `out`; then `out` as Text.
  // Six zero values, the constant, then the 30 bits left from the top.
  public func finish(out : [var Nat8], chk : Nat32, constant : Nat32) : Text {
    var c = chk;
    var i : Nat32 = 0;
    while (i < 6) {
      c := step(c, 0);
      i +%= 1;
    };
    c ^= constant;
    var o = out.size().toNat32() -% 6;
    var shift : Nat32 = 30;
    while (shift > 0) {
      shift -%= 5;
      out[o.toNat()] := charset[((c >> shift) & 31).toNat()];
      o +%= 1;
    };
    ascii(out.toBlob());
  };

  // The hrp of the Bech32 string `s`, in lowercase, after the checks of
  // `Bech32.decode` that come before the values: characters from '!' to '~',
  // one case, a separator after a non-empty hrp and before at least six
  // characters, 90 characters at most.
  public func split(s : Blob) : Result<Blob, Text> {
    let n = s.size().toNat32();
    var sep : Nat32 = 0; // the last '1'
    var lowercase = false;
    var uppercase = false;
    var i : Nat32 = 0;
    while (i < n) {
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
    if (n > 90 or sep == 0 or sep +% 7 > n) {
      return #err("Bad separator position: " # sep.toNat().toText());
    };
    let hrp = VarArray.repeat<Nat8>(0, sep.toNat());
    i := 0;
    while (i < sep) {
      let c = s[i.toNat()];
      hrp[i.toNat()] := if (c >= 0x41 and c <= 0x5a) c + 0x20 else c;
      i +%= 1;
    };
    #ok(hrp.toBlob());
  };

  // The encoding whose constant the checksum `c` left, unless a character
  // was outside the charset (`invalid`, the last one).
  public func verify(c : Nat32, invalid : ?Nat8) : Result<Encoding, Text> {
    switch (invalid) {
      case (?ch) return #err("Invalid character found: " # ch.toText());
      case null {};
    };
    if (c == constant(#BECH32)) return #ok(#BECH32);
    if (c == constant(#BECH32M)) return #ok(#BECH32M);
    #err("Checksum verification failed.");
  };

  // ASCII bytes as Text.
  public func ascii(bytes : Blob) : Text {
    switch (bytes.decodeUtf8()) {
      case (?t) t;
      case null Runtime.trap("unreachable");
    };
  };
};
