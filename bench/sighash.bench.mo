// Benchmarks for signing every input of a transaction: one
// `Sighash.Cache` for all inputs, against the existing `Transaction`
// functions called per input. Each run hashes all inputs of a transaction
// with 1, 10 or 100 inputs and two outputs.

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat32 "mo:core/Nat32";
import VarArray "mo:core/VarArray";

import Bench "mo:bench-helper";

import Script "../src/bitcoin/Script";
import Sighash "../src/bitcoin/Sighash";
import Transaction "../src/bitcoin/Transaction";
import TxInput "../src/bitcoin/TxInput";
import TxOutput "../src/bitcoin/TxOutput";
import Witness "../src/bitcoin/Witness";

module {
  public func init() : Bench.V1 {
    let sizes = [1, 10, 100];
    let schema : Bench.Schema = {
      name = "Signature hashes of all inputs";
      description = "One Sighash.Cache for all inputs against the Transaction functions per input";
      rows = [
        "Cache.taproot",
        "createTaprootKeySpendSignatureHash",
        "Cache.legacy",
        "createP2pkhSignatureHash",
        "Cache.segwitV0",
      ];
      cols = sizes.map<Nat, Text>(func n = debug_show n # " inputs");
    };

    let taprootScript : Script.Script = [#opcode(#OP_1), #data(Array.repeat<Nat8>(0x5a, 32))];
    let p2pkhScript : Script.Script = [
      #opcode(#OP_DUP),
      #opcode(#OP_HASH160),
      #data(Array.repeat<Nat8>(0x14, 20)),
      #opcode(#OP_EQUALVERIFY),
      #opcode(#OP_CHECKSIG),
    ];
    let p2wpkhCode = Sighash.p2wpkhScriptCode(Array.repeat<Nat8>(0x14, 20));

    func transaction(n : Nat) : Transaction.Transaction {
      let inputs = Array.tabulate<TxInput.TxInput>(
        n,
        func i = TxInput.TxInput({ txid = Array.tabulate<Nat8>(32, func j = (i + j).toNat8()).toBlob(); vout = i.toNat32() }, 0xfffffffd),
      );
      let outputs = [TxOutput.TxOutput(50_000, taprootScript), TxOutput.TxOutput(12_345, p2pkhScript)];
      Transaction.Transaction(2, inputs, outputs, VarArray.repeat<Witness.Witness>(Witness.EMPTY_WITNESS, n), 0);
    };
    let txs = sizes.map(transaction);
    let amounts = sizes.map<Nat, [Nat64]>(func n = Array.tabulate<Nat64>(n, func i = 100_000 + i.toNat64()));
    let spent = amounts.map<[Nat64], [TxOutput.TxOutput]>(func a = a.map<Nat64, TxOutput.TxOutput>(func x = TxOutput.TxOutput(x, taprootScript)));

    Bench.V1(
      schema,
      func(ri : Nat, ci : Nat) {
        let tx = txs[ci];
        let n = sizes[ci];
        switch ri {
          case 0 {
            let cache = Sighash.Cache(tx, spent[ci]);
            for (i in Nat.range(0, n)) ignore cache.taproot(i.toNat32(), 0x00, null, null);
          };
          case 1 {
            for (i in Nat.range(0, n)) ignore tx.createTaprootKeySpendSignatureHash(amounts[ci], taprootScript, i.toNat32());
          };
          case 2 {
            let cache = Sighash.Cache(tx, []);
            for (i in Nat.range(0, n)) ignore cache.legacy(i.toNat32(), p2pkhScript, 0x01);
          };
          case 3 {
            for (i in Nat.range(0, n)) ignore tx.createP2pkhSignatureHash(p2pkhScript, i.toNat32(), 0x01);
          };
          case _ {
            let cache = Sighash.Cache(tx, []);
            for (i in Nat.range(0, n)) ignore cache.segwitV0(i.toNat32(), p2wpkhCode, amounts[ci][i], 0x01);
          };
        };
      },
    );
  };
};
