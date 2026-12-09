import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Runtime "mo:core/Runtime";
import Text "mo:core/Text";
import VarArray "mo:core/VarArray";

import Bench "mo:bench-helper";

import Schnorr "../src/schnorr/Schnorr";
import Bip340 "../test/schnorr/bip340TestVectors";

module {

  // Minimal hex decoder (lowercase/uppercase supported)
  func toNibble(c : Nat8) : Nat8 {
    if (c >= 0x30 and c <= 0x39) { return c - 0x30 };
    let cl = if (c >= 0x41 and c <= 0x5a) c + 32 else c; // upper->lower
    if (cl >= 0x61 and cl <= 0x66) { return cl - 0x61 + 10 };
    0;
  };
  func decode(t : Text) : [Nat8] {
    let b = Blob.toArray(Text.encodeUtf8(t));
    let out = VarArray.repeat<Nat8>(0, b.size() / 2);
    for (i in out.keys()) {
      out[i] := (toNibble(b[2 * i]) << 4) + toNibble(b[2 * i + 1]);
    };
    out.toArray();
  };

  public func init() : Bench.V1 {
    let schema : Bench.Schema = {
      name = "BIP340 Schnorr verify";
      description = "verifyBytes decodes the signature and the 32-byte public key (lift_x) and verifies; verify reuses both decoded; decodePublicKey is lift_x alone";
      rows = ["verifyBytes", "verify (decoded)", "decodePublicKey"];
      cols = ["vector 0", "vector 1", "vector 2"];
    };

    // Valid signatures of 32-byte messages, the size Bitcoin signs.
    let samples = Array.tabulate<([Nat8], [Nat8], [Nat8])>(
      3,
      func i {
        let v = Bip340.vectors[i];
        (decode(v.signature), decode(v.publicKey), decode(v.message));
      },
    );
    let decoded = samples.map<([Nat8], [Nat8], [Nat8]), (Schnorr.Signature, Schnorr.PublicKey)>(
      func(sig, key, _) {
        switch (Schnorr.decodeSignature(sig), Schnorr.decodePublicKey(key)) {
          case (#ok(s), #ok(k)) (s, k);
          case _ Runtime.trap("Invalid Schnorr benchmark fixture");
        };
      }
    );

    func run(ri : Nat, ci : Nat) {
      let (sig, key, msg) = samples[ci];
      switch (ri) {
        case (0) ignore Schnorr.verifyBytes(sig, key, msg);
        case (1) {
          let (s, k) = decoded[ci];
          ignore Schnorr.verify(s, k, msg);
        };
        case (2) ignore Schnorr.decodePublicKey(key);
        case (_) {};
      };
    };

    Bench.V1(schema, run);
  };
};
