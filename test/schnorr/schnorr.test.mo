// @testmode wasi

import Array "mo:core/Array";
import Runtime "mo:core/Runtime";

import { suite; test } "mo:test";

import Schnorr "../../src/schnorr/Schnorr";
import Hex "../Hex";
import Bip340 "bip340TestVectors";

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

suite(
  "BIP340 test vectors",
  func() {
    for (v in Bip340.vectors.values()) {
      test(
        "vector " # debug_show (v.index) # (if (v.comment == "") "" else ": " # v.comment),
        func() {
          let (publicKey, message, signature) = (hex(v.publicKey), hex(v.message), hex(v.signature));
          assert Schnorr.verifyBytes(signature, publicKey, message) == v.valid;
          switch (Schnorr.decodeSignature(signature), Schnorr.decodePublicKey(publicKey)) {
            case (#ok(sig), #ok(key)) {
              assert Schnorr.verify(sig, key, message) == v.valid;
            };
            case _ assert not v.valid;
          };
        },
      );
    };
  },
);

suite(
  "decoding",
  func() {
    let vector = Bip340.vectors[0];
    let publicKey = hex(vector.publicKey);
    let signature = hex(vector.signature);

    test(
      "a public key is even-y lifted",
      func() {
        let #ok(key) = Schnorr.decodePublicKey(publicKey) else Runtime.trap("decode");
        assert key.x == 0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9;
        assert key.y % 2 == 0;
      },
    );

    test(
      "public keys of the wrong size",
      func() {
        for (size in [0, 31, 33, 65].values()) {
          let bytes = if (size <= 32) publicKey.sliceToArray(0, size) else publicKey.concat(publicKey).sliceToArray(0, size);
          assert isErr(Schnorr.decodePublicKey(bytes), "Public key must be 32 bytes.");
        };
      },
    );

    test(
      "a public key not on the curve (vector 5)",
      func() {
        assert isErr(Schnorr.decodePublicKey(hex(Bip340.vectors[5].publicKey)), "Public key is not on the curve.");
      },
    );

    test(
      "a public key of p or more (vector 14)",
      func() {
        assert isErr(Schnorr.decodePublicKey(hex(Bip340.vectors[14].publicKey)), "Public key is not a field element.");
      },
    );

    test(
      "signatures of the wrong size",
      func() {
        for (size in [0, 63].values()) {
          assert isErr(Schnorr.decodeSignature(signature.sliceToArray(0, size)), "Signature must be 64 bytes.");
        };
        // A Taproot signature with its sighash type byte still attached.
        assert isErr(Schnorr.decodeSignature(signature.concat([0x01 : Nat8])), "Signature must be 64 bytes.");
        assert not Schnorr.verifyBytes(signature.concat([0x01 : Nat8]), publicKey, hex(vector.message));
      },
    );

    test(
      "r equal to p (vector 12)",
      func() {
        assert isErr(Schnorr.decodeSignature(hex(Bip340.vectors[12].signature)), "Signature r is too large.");
      },
    );

    test(
      "s equal to n (vector 13)",
      func() {
        assert isErr(Schnorr.decodeSignature(hex(Bip340.vectors[13].signature)), "Signature s is too large.");
      },
    );
  },
);

suite(
  "verify",
  func() {
    test(
      "a decoded key verifies several signatures",
      func() {
        let #ok(key) = Schnorr.decodePublicKey(hex(Bip340.vectors[15].publicKey)) else Runtime.trap("decode");
        for (i in [15, 16, 17, 18].values()) {
          let v = Bip340.vectors[i];
          let #ok(sig) = Schnorr.decodeSignature(hex(v.signature)) else Runtime.trap("decode");
          assert Schnorr.verify(sig, key, hex(v.message));
          assert not Schnorr.verify(sig, key, hex(v.message).concat([0x00 : Nat8]));
        };
      },
    );

    test(
      "out-of-range records are rejected",
      func() {
        let v = Bip340.vectors[0];
        let #ok(key) = Schnorr.decodePublicKey(hex(v.publicKey)) else Runtime.trap("decode");
        let #ok(sig) = Schnorr.decodeSignature(hex(v.signature)) else Runtime.trap("decode");
        let p = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f;
        let n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        assert Schnorr.verify(sig, key, hex(v.message));
        assert not Schnorr.verify({ sig with r = sig.r + p }, key, hex(v.message));
        assert not Schnorr.verify({ sig with s = sig.s + n }, key, hex(v.message));
      },
    );
  },
);
