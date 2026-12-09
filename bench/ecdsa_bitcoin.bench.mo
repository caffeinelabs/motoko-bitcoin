// Benchmarks for ECDSA as Bitcoin Core checks it (`Ecdsa.verifyBitcoin`,
// `Ecdsa.verifyHash`, `Publickey.decodeBitcoin`), on one of Core's own
// checks: the same signature and hash with the key compressed (33 bytes)
// and uncompressed (65 bytes).

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Runtime "mo:core/Runtime";

import Bench "mo:bench-helper";

import Der "../src/ecdsa/Der";
import Ecdsa "../src/ecdsa/Ecdsa";
import Publickey "../src/ecdsa/Publickey";
import Hex "../test/Hex";

module {
  func hex(text : Text) : [Nat8] {
    switch (Hex.decode(text)) {
      case (#ok(bytes)) bytes;
      case (#err(_)) Runtime.trap("Invalid benchmark fixture");
    };
  };

  public func init() : Bench.V1 {
    let schema : Bench.Schema = {
      name = "ECDSA as Bitcoin Core checks it";
      description = "verifyBitcoin (decode key and lax DER, then verify), verifyHash with a decoded key, and decodeBitcoin";
      rows = ["verifyBitcoin", "verifyHash", "decodeBitcoin"];
      cols = ["uncompressed", "compressed"];
    };

    let x = "8282263212c609d9ea2a6e3e172de238d8c39cabd5ac1ca10646e23fd5f51508";
    let keys = [
      hex("04" # x # "11f8a8098557dfe45e8256e830b60ace62d613ac2f7b17bed31b6eaff6e26caf"),
      hex("03" # x),
    ];
    let hash = hex("cd27a486f28420a7ed6b216f09b42ec7bf5da0cb2182ab0a80163dc26909f17e");
    let signature : Blob = hex("304402204710a85181663b32d25c70ec2bbd14adff5ddfff6cb50d09e155ef5f541fc86c0220056b0cc949be9386ecc5f6c2ac0493269031dbb185781db90171b54ac1277902").toBlob();
    let #ok(sig) = Der.decodeSignatureLax(signature) else Runtime.trap("signature");
    let #ok(key) = Publickey.decodeBitcoin(keys[0]) else Runtime.trap("key");
    for (k in keys.values()) assert Ecdsa.verifyBitcoin(signature, k, hash);

    Bench.V1(
      schema,
      func(ri : Nat, ci : Nat) {
        switch ri {
          case 0 ignore Ecdsa.verifyBitcoin(signature, keys[ci], hash);
          case 1 ignore Ecdsa.verifyHash(sig, key, hash);
          case _ ignore Publickey.decodeBitcoin(keys[ci]);
        };
      },
    );
  };
};
