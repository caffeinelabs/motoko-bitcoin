// @testmode wasi

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";
import { suite; test } "mo:test";

import Affine "../../src/ec/Affine";
import Curves "../../src/ec/Curves";
import Der "../../src/ecdsa/Der";
import Ecdsa "../../src/ecdsa/Ecdsa";
import Publickey "../../src/ecdsa/Publickey";
import Hex "../Hex";
import Core "bitcoinCoreChecks";

func hex(text : Text) : [Nat8] {
  switch (Hex.decode(text)) {
    case (#ok(bytes)) bytes;
    case (#err(_)) Runtime.trap("Could not decode test data.");
  };
};

func isErr<T>(result : { #ok : T; #err : Text }, message : Text) : Bool {
  switch result {
    case (#err(m)) m == message;
    case (#ok(_)) false;
  };
};

// Der.decodeSignatureLax of `text` is #ok({ r; s }).
func lax(text : Text, r : Nat, s : Nat) : Bool {
  switch (Der.decodeSignatureLax(hex(text).toBlob())) {
    case (#ok(sig)) sig.r == r and sig.s == s;
    case (#err(_)) false;
  };
};

func laxErr(text : Text, message : Text) : Bool = isErr(Der.decodeSignatureLax(hex(text).toBlob()), message);

// One of Core's checks: the generator G as the key, uncompressed.
let G_X = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
let G_Y = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"; // even
let HASH = "cd3808fc5cbf9f2190d9b867b4498f234212984b8c879f296cf8e792b622a2f4";
let R = "0a5c6163f07b8d3b013c4d1d6dba25e780b39658d79ba37af7057a3b7f15ffa1";
let S = "1fd9b4eaa9943f734928b99a83592c2e7bf342ea2680f6a2bb705167966b7420";
let SIG = "30440220" # R # "0220" # S;
// The same signature with n - s.
let SIG_HIGH_S = "30450220" # R # "022100e0264b15566bc08cb6d746657ca6d3d03ebb99fc88c7a99904620d2539cacd21";
let r = 0x0a5c6163f07b8d3b013c4d1d6dba25e780b39658d79ba37af7057a3b7f15ffa1;
let s = 0x1fd9b4eaa9943f734928b99a83592c2e7bf342ea2680f6a2bb705167966b7420;
let N = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
let P = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
// x = 1 is on the curve; x = p + 1 is the same x modulo p.
let ONE_PLUS_P = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30";

suite(
  "Bitcoin Core's checks",
  func() {
    var i = 0;
    for (check in Core.checks.values()) {
      test(
        "check " # debug_show i # (if (check.valid) " (valid)" else " (invalid)"),
        func() {
          let result = Ecdsa.verifyBitcoin(hex(check.signature).toBlob(), hex(check.publicKey), hex(check.hash));
          assert result == check.valid;
        },
      );
      i += 1;
    };
  },
);

suite(
  "Der.decodeSignatureLax",
  func() {
    test("strict DER", func() { assert lax(SIG, r, s) });
    test(
      "agrees with decodeSignature on strict DER",
      func() {
        let #ok(strict) = Der.decodeSignature(hex(SIG).toBlob()) else Runtime.trap("strict");
        assert strict.r == r and strict.s == s;
      },
    );
    test("long-form lengths", func() { assert lax("308144028120" # R # "028120" # S, r, s) });
    test("long-form lengths with leading zero bytes", func() { assert lax("304402820020" # R # "02820020" # S, r, s) });
    test("a long-form length of 4 bytes fails", func() { assert laxErr("3044028401000000" # R, "Missing r INTEGER.") });
    test("excess zero padding", func() { assert lax("30470223000000" # R # "0220" # S, r, s) });
    test("a 33-byte R with a leading zero", func() { assert lax("3045022100" # R # "0220" # S, r, s) });
    test("negative R", func() { assert lax("3025020180" # "0220" # S, 0x80, s) });
    test("trailing bytes", func() { assert lax(SIG # "ffff", r, s) });
    test("the SEQUENCE length is not checked", func() { assert lax("3000" # "0220" # R # "0220" # S, r, s) });
    test("empty", func() { assert laxErr("", "Missing SEQUENCE tag.") });
    test("no SEQUENCE tag", func() { assert laxErr("3144" # "0220" # R # "0220" # S, "Missing SEQUENCE tag.") });
    test("only the SEQUENCE tag", func() { assert laxErr("30", "Missing SEQUENCE tag.") });
    test("a SEQUENCE length past the end", func() { assert laxErr("308a0201010201", "Invalid SEQUENCE length.") });
    test("missing R", func() { assert laxErr("3000", "Missing r INTEGER.") });
    test("R past the end", func() { assert laxErr("30000205010101", "Missing r INTEGER.") });
    test("missing S", func() { assert laxErr("3003020101", "Missing s INTEGER.") });
    test("S past the end", func() { assert laxErr("3006020101020501", "Missing s INTEGER.") });
    test("R over 32 bytes gives (0, 0)", func() { assert lax("3046022101" # R # "0220" # S, 0, 0) });
    test("S over 32 bytes gives (0, 0)", func() { assert lax("30460220" # R # "022101" # S, 0, 0) });
    test("R = n gives (0, 0)", func() { assert lax("30440220" # N # "0220" # S, 0, 0) });
    test("S = n gives (0, 0)", func() { assert lax("30440220" # R # "0220" # N, 0, 0) });
  },
);

suite(
  "Publickey.decodeBitcoin",
  func() {
    func point(bytes : [Nat8]) : ?(Nat, Nat) {
      switch (Publickey.decodeBitcoin(bytes)) {
        case (#ok(key)) ?(key.coords.x.value, key.coords.y.value);
        case (#err(_)) null;
      };
    };
    let g = ?(Curves.secp256k1.gx, Curves.secp256k1.gy);

    test("uncompressed", func() { assert point(hex("04" # G_X # G_Y)) == g });
    test("compressed", func() { assert point(hex("02" # G_X)) == g });
    test("hybrid with an even y", func() { assert point(hex("06" # G_X # G_Y)) == g });
    test(
      "hybrid with an odd y",
      func() {
        let #ok(key) = Publickey.decodeBitcoin(hex("03" # G_X)) else Runtime.trap("decode");
        let bytes = Affine.toBytes(#point(key.coords.x, key.coords.y, key.curve), false);
        let hybrid = [[0x07 : Nat8], bytes.sliceToArray(1, 65)].flatten();
        assert point(hybrid) == ?(key.coords.x.value, key.coords.y.value);
      },
    );
    test("hybrid prefix of the wrong parity", func() { assert isErr(Publickey.decodeBitcoin(hex("07" # G_X # G_Y)), "Hybrid prefix does not match y.") });
    test(
      "x = p + 1 fails, where decode reduces it",
      func() {
        assert isErr(Publickey.decodeBitcoin(hex("02" # ONE_PLUS_P)), "Coordinate is not a field element.");
        switch (Publickey.decode(#sec1(hex("02" # ONE_PLUS_P), Curves.secp256k1))) {
          case (#ok(key)) assert key.coords.x.value == 1;
          case (#err(_)) assert false;
        };
      },
    );
    test("x = p", func() { assert isErr(Publickey.decodeBitcoin(hex("04" # P # G_Y)), "Coordinate is not a field element.") });
    test("y = p", func() { assert isErr(Publickey.decodeBitcoin(hex("04" # G_X # P)), "Coordinate is not a field element.") });
    test("off the curve, uncompressed", func() { assert isErr(Publickey.decodeBitcoin(hex("04" # G_X # G_X)), "Point not on curve.") });
    test(
      "off the curve, compressed (x = 5)",
      func() {
        assert isErr(Publickey.decodeBitcoin(hex("020000000000000000000000000000000000000000000000000000000000000005")), "Point not on curve.");
      },
    );
    test("empty", func() { assert isErr(Publickey.decodeBitcoin([]), "Invalid public key size.") });
    test("prefix 05", func() { assert isErr(Publickey.decodeBitcoin(hex("05" # G_X)), "Invalid public key prefix.") });
    test("prefix 00", func() { assert isErr(Publickey.decodeBitcoin(hex("00")), "Invalid public key prefix.") });
    test("compressed prefix, 65 bytes", func() { assert isErr(Publickey.decodeBitcoin(hex("02" # G_X # G_Y)), "Invalid public key size.") });
    test("uncompressed prefix, 33 bytes", func() { assert isErr(Publickey.decodeBitcoin(hex("04" # G_X)), "Invalid public key size.") });
    test("32 bytes", func() { assert isErr(Publickey.decodeBitcoin(hex("02" # G_X).sliceToArray(0, 32)), "Invalid public key size.") });
  },
);

suite(
  "Ecdsa.verifyHash and verifyBitcoin",
  func() {
    let #ok(key) = Publickey.decodeBitcoin(hex("04" # G_X # G_Y)) else Runtime.trap("key");
    let hash = hex(HASH);

    test("verifyHash", func() { assert Ecdsa.verifyHash({ r; s }, key, hash) });
    test(
      "a high s verifies",
      func() {
        let n = Curves.secp256k1.r;
        assert Ecdsa.verifyHash({ r; s = n - s }, key, hash);
      },
    );
    test(
      "another hash fails",
      func() {
        let other = hex("dd3808fc5cbf9f2190d9b867b4498f234212984b8c879f296cf8e792b622a2f4");
        assert not Ecdsa.verifyHash({ r; s }, key, other);
      },
    );
    test("a hash of 31 bytes fails", func() { assert not Ecdsa.verifyHash({ r; s }, key, hash.sliceToArray(0, 31)) });
    test("a hash of 33 bytes fails", func() { assert not Ecdsa.verifyHash({ r; s }, key, [hash, [0 : Nat8]].flatten()) });
    test(
      "verify is verifyHash of the SHA-256 hash",
      func() {
        let message : [Nat8] = [1, 2, 3];
        let digest = Sha256.fromArray(#sha256, message).toArray();
        assert Ecdsa.verify({ r; s }, key, message) == Ecdsa.verifyHash({ r; s }, key, digest);
        assert not Ecdsa.verify({ r; s }, key, message);
      },
    );
    test("verifyBitcoin, uncompressed key", func() { assert Ecdsa.verifyBitcoin(hex(SIG).toBlob(), hex("04" # G_X # G_Y), hash) });
    test("verifyBitcoin, compressed key", func() { assert Ecdsa.verifyBitcoin(hex(SIG).toBlob(), hex("02" # G_X), hash) });
    test("verifyBitcoin, hybrid key", func() { assert Ecdsa.verifyBitcoin(hex(SIG).toBlob(), hex("06" # G_X # G_Y), hash) });
    test("verifyBitcoin, high s", func() { assert Ecdsa.verifyBitcoin(hex(SIG_HIGH_S).toBlob(), hex("02" # G_X), hash) });
    test("verifyBitcoin, lax DER", func() { assert Ecdsa.verifyBitcoin(hex("308144028120" # R # "028120" # S # "00").toBlob(), hex("02" # G_X), hash) });
    test("verifyBitcoin, odd-y key fails", func() { assert not Ecdsa.verifyBitcoin(hex(SIG).toBlob(), hex("03" # G_X), hash) });
    test("verifyBitcoin, bad key fails", func() { assert not Ecdsa.verifyBitcoin(hex(SIG).toBlob(), hex("07" # G_X # G_Y), hash) });
    test("verifyBitcoin, bad signature fails", func() { assert not Ecdsa.verifyBitcoin(hex("3003020101").toBlob(), hex("02" # G_X), hash) });
    test("verifyBitcoin, overflowing r fails", func() { assert not Ecdsa.verifyBitcoin(hex("30440220" # N # "0220" # S).toBlob(), hex("02" # G_X), hash) });
  },
);
