// @testmode wasi

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Int32 "mo:core/Int32";
import Nat "mo:core/Nat";
import Nat32 "mo:core/Nat32";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";
import { suite; test } "mo:test";

import P2tr "../../src/bitcoin/P2tr";
import Script "../../src/bitcoin/Script";
import Sighash "../../src/bitcoin/Sighash";
import Transaction "../../src/bitcoin/Transaction";
import TxInput "../../src/bitcoin/TxInput";
import TxOutput "../../src/bitcoin/TxOutput";
import Hex "../Hex";
import Libbtc "p2pkhSighashTestVectors";
import P2trVectors "p2trTestVectors";
import Core "sighashCoreVectors";
import Vectors "sighashVectors";

func hex(text : Text) : [Nat8] {
  switch (Hex.decode(text)) {
    case (#ok(bytes)) bytes;
    case (#err(_)) Runtime.trap("Could not decode test data.");
  };
};

func reversed(bytes : [Nat8]) : [Nat8] = Array.tabulate<Nat8>(bytes.size(), func i = bytes[bytes.size() - 1 - i]);

func tx(text : Text) : Transaction.Transaction {
  switch (Transaction.fromBytes(hex(text).values())) {
    case (#ok(tx)) tx;
    case (#err(message)) Runtime.trap(message);
  };
};

func script(text : Text) : Script.Script {
  switch (Script.fromBytes(hex(text).values(), false)) {
    case (#ok(script)) script;
    case (#err(message)) Runtime.trap(message);
  };
};

func sha256(parts : [[Nat8]]) : [Nat8] = Sha256.fromArray(#sha256, parts.flatten()).toArray();

func le32(x : Nat32) : [Nat8] = [(x & 0xff).toNat8(), ((x >> 8) & 0xff).toNat8(), ((x >> 16) & 0xff).toNat8(), (x >> 24).toNat8()];

suite(
  "BIP341 key path spending",
  func() {
    let v = Vectors.bip341;
    let t = tx(v.tx);
    let spent = v.spent.map<{ scriptPubKey : Text; amount : Nat64 }, TxOutput.TxOutput>(
      func(o) = TxOutput.TxOutput(o.amount, script(o.scriptPubKey))
    );

    test(
      "the inputs and spent outputs match the vectors' intermediary hashes",
      func() {
        let prevouts = t.txInputs.map<TxInput.TxInput, [Nat8]>(func(i) = [i.prevOutput.txid.toArray(), le32(i.prevOutput.vout)].flatten());
        assert sha256(prevouts) == hex(v.hashPrevouts);
        assert sha256(t.txInputs.map<TxInput.TxInput, [Nat8]>(func(i) = le32(i.sequence))) == hex(v.hashSequences);
        // hashOutputs differs: output 1 was replaced (see the vectors).
        assert sha256(t.txOutputs.map<TxOutput.TxOutput, [Nat8]>(func(o) = o.toBytes())) != hex(v.hashOutputs);
        assert sha256(spent.map<TxOutput.TxOutput, [Nat8]>(func(o) = o.toBytes().sliceToArray(0, 8))) == hex(v.hashAmounts);
        assert sha256(spent.map<TxOutput.TxOutput, [Nat8]>(func(o) = Script.toBytes(o.scriptPubKey))) == hex(v.hashScriptPubkeys);
      },
    );

    let cache = Sighash.Cache(t, spent);
    for (input in v.inputs.values()) if (not input.usesOutput1) {
      test(
        "input " # debug_show input.index # ", hash type " # debug_show input.hashType,
        func() {
          assert cache.taproot(input.index, input.hashType, null, null) == ?hex(input.sigHash);
          // A fresh Cache computes the same hash.
          assert Sighash.Cache(t, spent).taproot(input.index, input.hashType, null, null) == ?hex(input.sigHash);
        },
      );
    };
  },
);

suite(
  "taproot, every hash type with annex and tapscript",
  func() {
    let v = Vectors.bip341;
    let spent = v.spent.map<{ scriptPubKey : Text; amount : Nat64 }, TxOutput.TxOutput>(
      func(o) = TxOutput.TxOutput(o.amount, script(o.scriptPubKey))
    );
    let cache = Sighash.Cache(tx(v.tx), spent);
    for (r in Vectors.taproot.values()) {
      test(
        "input " # debug_show r.index # ", hash type " # debug_show r.hashType # (if (r.annex) ", annex" else "") # (switch (r.codesepPos) { case (?p) ", tapscript, codesepPos " # debug_show p; case null "" }),
        func() {
          let annex = if (r.annex) ?Vectors.taprootAnnex else null;
          let leaf = switch (r.codesepPos) {
            case (?codesepPos) ?{ leafHash = Vectors.taprootLeafHash; codesepPos };
            case null null;
          };
          let expected = switch (r.sigHash) { case (?h) ?hex(h); case null null };
          assert cache.taproot(r.index, r.hashType, annex, leaf) == expected;
        },
      );
    };
  },
);

suite(
  "BIP143 examples",
  func() {
    for (v in Vectors.bip143.values()) {
      test(
        v.name # ", input " # debug_show v.index # ", hash type " # debug_show v.hashType,
        func() {
          let cache = Sighash.Cache(tx(v.tx), []);
          assert cache.segwitV0(v.index, script(v.scriptCode), v.amount, v.hashType) == hex(v.sigHash);
        },
      );
    };
    test(
      "p2wpkhScriptCode builds the P2WPKH examples' script code",
      func() {
        for (v in Vectors.bip143.values()) {
          if (v.name == "Native P2WPKH" or v.name == "P2SH-P2WPKH") {
            let code = hex(v.scriptCode);
            assert Sighash.p2wpkhScriptCode(code.sliceToArray(3, 23)) == script(v.scriptCode);
          };
        };
      },
    );
  },
);

suite(
  "Bitcoin Core's sighash.json",
  func() {
    for (v in Core.vectors.values()) {
      test(
        "vector " # debug_show v.index # ", hash type " # debug_show v.hashType,
        func() {
          let cache = Sighash.Cache(tx(v.tx), []);
          assert cache.legacy(v.input, script(v.script), v.hashType) == hex(v.sigHash);
        },
      );
    };
  },
);

// The legacy vectors of p2pkhSighash.test.mo, which skipped all hash types
// but SIGHASH_ALL. (Its witness vectors have no amounts and give the
// scriptPubKey instead of the script code, so BIP143 can't be checked
// against them.)
suite(
  "libbtc legacy vectors, every hash type",
  func() {
    var i = 0;
    for (v in Libbtc.sighashTestCases.values()) {
      if (not v.witness) {
        test(
          "vector " # debug_show i # ", hash type " # debug_show v.hashType,
          func() {
            let cache = Sighash.Cache(tx(v.tx), []);
            let expected = reversed(hex(v.expectedResult));
            assert cache.legacy(v.inputIndex, script(v.script), Int32.toNat32(v.hashType)) == expected;
          },
        );
      };
      i += 1;
    };
  },
);

suite(
  "legacy",
  func() {
    // A transaction with two inputs and one output.
    let v = Vectors.bip143[2]; // Native P2WSH: two inputs, one output
    let t = tx(v.tx);
    let code = script("76a914a30741f8145e5acadf23f751864167f32e0963f788ac");

    test(
      "SIGHASH_SINGLE without a matching output returns one",
      func() {
        let one = Array.tabulate<Nat8>(32, func i = if (i == 0) 1 else 0);
        let cache = Sighash.Cache(t, []);
        assert cache.legacy(1, code, 0x03) == one;
        assert cache.legacy(1, code, 0x83) == one;
        assert cache.legacy(0, code, 0x03) != one;
      },
    );
    test(
      "doesn't change the transaction",
      func() {
        let before = t.toBytes();
        let cache = Sighash.Cache(t, []);
        for (hashType in ([0x01, 0x02, 0x03, 0x81, 0x82, 0x83] : [Nat32]).values()) {
          ignore cache.legacy(0, code, hashType);
        };
        assert t.toBytes() == before;
      },
    );
    test(
      "agrees with createP2pkhSignatureHash for SIGHASH_ALL",
      func() {
        let expected = Sighash.Cache(t, []).legacy(1, code, 0x01);
        assert t.createP2pkhSignatureHash(code, 1, 0x01) == expected;
      },
    );
    test(
      "removes OP_CODESEPARATOR",
      func() {
        let withSeparators : Script.Script = [#opcode(#OP_CODESEPARATOR), #opcode(#OP_DUP), #opcode(#OP_CODESEPARATOR)];
        let cache = Sighash.Cache(t, []);
        assert cache.legacy(0, withSeparators, 0x01) == cache.legacy(0, [#opcode(#OP_DUP)], 0x01);
      },
    );
  },
);

suite(
  "taproot",
  func() {
    let v = Vectors.bip341;
    let t = tx(v.tx);
    let spent = v.spent.map<{ scriptPubKey : Text; amount : Nat64 }, TxOutput.TxOutput>(
      func(o) = TxOutput.TxOutput(o.amount, script(o.scriptPubKey))
    );
    let cache = Sighash.Cache(t, spent);
    let leaf = { leafHash = Array.repeat<Nat8>(0x11, 32); codesepPos = 0xffffffff : Nat32 };

    test(
      "null without spent outputs, or with too few",
      func() {
        assert Sighash.Cache(t, []).taproot(0, 0x00, null, null) == null;
        assert Sighash.Cache(t, spent.sliceToArray(0, 8)).taproot(0, 0x00, null, null) == null;
      },
    );
    test(
      "null for undefined hash types",
      func() {
        for (hashType in ([0x04, 0x05, 0x40, 0x80, 0x84, 0xff] : [Nat8]).values()) {
          assert cache.taproot(0, hashType, null, null) == null;
        };
        for (hashType in ([0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83] : [Nat8]).values()) {
          assert cache.taproot(0, hashType, null, null) != null;
        };
      },
    );
    test(
      "null for SIGHASH_SINGLE without a matching output",
      func() {
        let outputs = t.txOutputs.size();
        assert outputs < t.txInputs.size();
        assert cache.taproot(outputs.toNat32(), 0x03, null, null) == null;
        assert cache.taproot(outputs.toNat32(), 0x83, null, null) == null;
        assert cache.taproot(outputs.toNat32(), 0x01, null, null) != null;
      },
    );
    test(
      "null for an annex without 0x50 or a leaf hash of the wrong size",
      func() {
        assert cache.taproot(0, 0x00, ?[], null) == null;
        assert cache.taproot(0, 0x00, ?[0x51], null) == null;
        assert cache.taproot(0, 0x00, null, ?{ leaf with leafHash = Array.repeat<Nat8>(0x11, 31) }) == null;
      },
    );
    test(
      "the annex and the leaf change the hash",
      func() {
        let base = cache.taproot(0, 0x00, null, null);
        let annexed = cache.taproot(0, 0x00, ?[0x50], null);
        let scripted = cache.taproot(0, 0x00, null, ?leaf);
        let both = cache.taproot(0, 0x00, ?[0x50], ?leaf);
        assert base != annexed and base != scripted and base != both and annexed != scripted and annexed != both and scripted != both;
        assert cache.taproot(0, 0x00, null, ?{ leaf with codesepPos = 0 }) != scripted;
      },
    );
    test(
      "SIGHASH_ANYONECANPAY doesn't depend on the other inputs",
      func() {
        // Replace input 0's spent output: input 1's ACP hash stays.
        let other = Array.tabulate<TxOutput.TxOutput>(spent.size(), func i = if (i == 0) TxOutput.TxOutput(1, []) else spent[i]);
        let otherCache = Sighash.Cache(t, other);
        assert otherCache.taproot(1, 0x81, null, null) == cache.taproot(1, 0x81, null, null);
        assert otherCache.taproot(1, 0x01, null, null) != cache.taproot(1, 0x01, null, null);
      },
    );
  },
);

suite(
  "taproot agrees with the existing functions when every input spends one scriptPubKey",
  func() {
    for (testCase in P2trVectors.testCases().values()) {
      test(
        debug_show testCase.numInputs # " inputs",
        func() {
          let t = testCase.transaction();
          let amounts = testCase.amounts();
          let own = testCase.ownScript();
          let spent = amounts.map<Nat64, TxOutput.TxOutput>(func(a) = TxOutput.TxOutput(a, own));
          let cache = Sighash.Cache(t, spent);
          let leafHash = P2tr.leafHash(testCase.leafScript());
          for (i in Nat.range(0, testCase.numInputs)) {
            let index = i.toNat32();
            assert cache.taproot(index, 0x00, null, null) == ?t.createTaprootKeySpendSignatureHash(amounts, own, index);
            assert cache.taproot(index, 0x00, null, ?{ leafHash; codesepPos = 0xffffffff }) == ?t.createTaprootScriptSpendSignatureHash(amounts, own, index, leafHash);
            assert cache.taproot(index, 0x00, null, null) == ?testCase.expectedKeySpendSigHashes[i];
          };
        },
      );
    };
  },
);
