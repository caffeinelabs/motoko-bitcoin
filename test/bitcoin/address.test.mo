import Array "mo:core/Array";
import Runtime "mo:core/Runtime";

import { test } "mo:test";

import Address "../../src/bitcoin/Address";
import P2tr "../../src/bitcoin/P2tr";
import Script "../../src/bitcoin/Script";
import Hex "../Hex";

func hex(t : Text) : [Nat8] = switch (Hex.decode(t)) {
  case (#ok bytes) bytes;
  case (#err msg) Runtime.trap(msg);
};

// Script.toBytes puts the script's length in front; drop it.
func bytes(script : Script.Script) : [Nat8] {
  let b = Script.toBytes(script);
  b.sliceToArray(1, b.size());
};

func scriptPubKeyHex(address : Text) : [Nat8] = switch (Address.addressFromText(address)) {
  case (#ok addr) switch (Address.scriptPubKey(addr)) {
    case (#ok script) bytes(script);
    case (#err msg) Runtime.trap(msg);
  };
  case (#err msg) Runtime.trap(msg);
};

// Addresses and their scriptPubKeys from BIP173 and BIP350.
let segwitVectors : [(Text, Text)] = [
  // P2WPKH (v0, 20 bytes).
  (
    "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
    "0014751e76e8199196d454941c45d1b3a323f1433bd6",
  ),
  // P2WSH (v0, 32 bytes).
  (
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
    "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
  ),
  (
    "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
    "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
  ),
  // P2TR (v1, 32 bytes).
  (
    "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
    "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
  ),
  (
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
    "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
  ),
  // Other witness versions and program sizes.
  (
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
    "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
  ),
  ("BC1SW50QGDZ25J", "6002751e"),
  (
    "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
    "5210751e76e8199196d454941c45d1b3a323",
  ),
];

test(
  "scriptPubKey of SegWit addresses of every witness version",
  func() {
    for ((address, expected) in segwitVectors.values()) {
      assert scriptPubKeyHex(address) == hex(expected);
    };
  },
);

test(
  "makeScriptFromP2trKeyAddress rejects SegWit addresses that aren't P2TR",
  func() {
    for (
      address in [
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
        "BC1SW50QGDZ25J",
      ].values()
    ) {
      assert P2tr.makeScriptFromP2trKeyAddress(address) == #err("Not a P2TR address.");
    };
    switch (P2tr.makeScriptFromP2trKeyAddress("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")) {
      case (#ok script) assert bytes(script) == hex("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
      case (#err msg) Runtime.trap(msg);
    };
  },
);
