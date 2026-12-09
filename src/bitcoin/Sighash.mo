/// Signature hashes for every hash type, as Bitcoin Core computes them:
/// legacy (bare and P2SH scripts), BIP143 (SegWit v0: P2WPKH, P2WSH and
/// their P2SH-wrapped forms) and BIP341 (taproot key paths) with BIP342's
/// extension (tapscript).
///
/// A `Cache` holds what all inputs of one transaction share, and computes
/// each shared hash once, on first use (Core's `PrecomputedTransactionData`).
/// Signing `n` inputs with one `Cache` hashes the transaction's prevouts,
/// sequences and outputs once instead of `n` times.
///
/// The hashes are returned in internal byte order: the 32 bytes that ECDSA
/// and Schnorr sign.
///
/// ```motoko name=import
/// import Sighash "mo:bitcoin/bitcoin/Sighash";
/// ```

import Array "mo:core/Array";
import Blob "mo:core/Blob";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat32 "mo:core/Nat32";
import Nat64 "mo:core/Nat64";
import Runtime "mo:core/Runtime";

import Sha256 "mo:sha2/Sha256";

import ByteUtils "../ByteUtils";
import Script "Script";
import Transaction "Transaction";
import TxInput "TxInput";
import TxOutput "TxOutput";
import Types "Types";

module {
  /// What a tapscript (BIP342) signature hash adds: the tapleaf hash of the
  /// script being executed (32 bytes) and the opcode position of the last
  /// executed `OP_CODESEPARATOR`, or `0xffffffff` if none was executed.
  public type Leaf = { leafHash : [Nat8]; codesepPos : Nat32 };

  /// The BIP143 script code of a P2WPKH input with the 20-byte
  /// `pubKeyHash`: `OP_DUP OP_HASH160 <pubKeyHash> OP_EQUALVERIFY
  /// OP_CHECKSIG`. Pass it to `Cache.segwitV0` for P2WPKH and P2SH-P2WPKH
  /// inputs. (For P2WSH, the script code is the witness script.)
  public func p2wpkhScriptCode(pubKeyHash : [Nat8]) : Script.Script {
    [
      #opcode(#OP_DUP),
      #opcode(#OP_HASH160),
      #data(pubKeyHash),
      #opcode(#OP_EQUALVERIFY),
      #opcode(#OP_CHECKSIG),
    ];
  };

  func le32(x : Nat32) : [Nat8] {
    [(x & 0xff).toNat8(), ((x >> 8) & 0xff).toNat8(), ((x >> 16) & 0xff).toNat8(), (x >> 24).toNat8()];
  };

  func le64(x : Nat64) : [Nat8] {
    Array.tabulate<Nat8>(8, func i = ((x >> (8 * i.toNat64())) & 0xff).toNat8());
  };

  func sha256(parts : [[Nat8]]) : [Nat8] {
    let d = Sha256.new(#sha256);
    for (p in parts.values()) d.writeArray(p);
    d.sum().toArray();
  };

  let ZERO32 : [Nat8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  // What legacy `SignatureHash` returns for SIGHASH_SINGLE without a
  // matching output: uint256 one, little-endian.
  let ONE : [Nat8] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  // CTxOut(): value -1, empty script.
  let NULL_OUTPUT : [Nat8] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
  let ZERO_SEQUENCE : [Nat8] = [0, 0, 0, 0];
  // SHA256("TapSighash"): written twice, it starts the tagged hash.
  let TAPSIGHASH_TAG : [Nat8] = [0xf4, 0x0a, 0x48, 0xdf, 0x4b, 0x2a, 0x70, 0xc8, 0xb4, 0x92, 0x4b, 0xf2, 0x65, 0x46, 0x61, 0xed, 0x3d, 0x95, 0xfd, 0x66, 0xa3, 0x13, 0xeb, 0x87, 0x23, 0x75, 0x97, 0xc6, 0x28, 0xe4, 0xa0, 0x31];

  /// Signature hashes of the inputs of `tx`, which spends `spent`: the
  /// outputs its inputs spend, one per input, in input order. Pass `[]` if
  /// they aren't known; the legacy and BIP143 hashes don't need them, and
  /// `taproot` then returns `null`.
  ///
  /// The hashes read each input's outpoint and sequence, the outputs, the
  /// version and the locktime, which a `Transaction` can't change. They
  /// don't read input scripts or witnesses, so filling those in while
  /// signing doesn't affect a `Cache`. The `spent` array must not change
  /// while the `Cache` is in use.
  ///
  /// Each function traps when `txInputIndex` is not below the number of
  /// inputs, and when a script has a `#data` element larger than
  /// `2^32 - 1` bytes (inherited from `Script.toBytes`).
  public class Cache(tx : Transaction.Transaction, spent : [TxOutput.TxOutput]) {
    let inputCount : Nat = tx.txInputs.size();
    let outputCount : Nat = tx.txOutputs.size();
    let version : [Nat8] = le32(tx.version);
    let locktime : [Nat8] = le32(tx.locktime);
    // Per input: txid and vout (36 bytes), and the sequence (4 bytes).
    let outpoints : [[Nat8]] = tx.txInputs.map<TxInput.TxInput, [Nat8]>(
      func(input) = [input.prevOutput.txid.toArray(), le32(input.prevOutput.vout)].flatten()
    );
    let sequences : [[Nat8]] = tx.txInputs.map<TxInput.TxInput, [Nat8]>(func(input) = le32(input.sequence));
    // Per output: value, then the script with its length.
    let outputs : [[Nat8]] = tx.txOutputs.map<TxOutput.TxOutput, [Nat8]>(func(output) = output.toBytes());

    // Computed on first use. BIP341 uses the single SHA256 of prevouts,
    // amounts, scriptPubKeys, sequences and outputs; BIP143 the double
    // SHA256 of prevouts, sequences and outputs.
    var shaPrevouts_ : ?[Nat8] = null;
    var shaSequences_ : ?[Nat8] = null;
    var shaOutputs_ : ?[Nat8] = null;
    var shaAmounts_ : ?[Nat8] = null;
    var shaScriptPubKeys_ : ?[Nat8] = null;
    var hashPrevouts_ : ?[Nat8] = null;
    var hashSequence_ : ?[Nat8] = null;
    var hashOutputs_ : ?[Nat8] = null;
    // The SHA256 of one output (SIGHASH_SINGLE), for the last index asked.
    var singleOutput_ : ?(Nat, [Nat8]) = null;
    // Legacy: each input as serialized when another input is signed (empty
    // script), with its sequence (ALL) or zero (NONE, SINGLE); and the
    // output count followed by all outputs.
    var blanked_ : ?[[Nat8]] = null;
    var blankedNoSequence_ : ?[[Nat8]] = null;
    var allOutputs_ : ?[Nat8] = null;

    func once(cached : ?[Nat8], set : [Nat8] -> (), compute : () -> [Nat8]) : [Nat8] {
      switch cached {
        case (?h) h;
        case null { let h = compute(); set(h); h };
      };
    };

    func shaPrevouts() : [Nat8] = once(shaPrevouts_, func h = shaPrevouts_ := ?h, func() = sha256(outpoints));
    func shaSequences() : [Nat8] = once(shaSequences_, func h = shaSequences_ := ?h, func() = sha256(sequences));
    func shaOutputs() : [Nat8] = once(shaOutputs_, func h = shaOutputs_ := ?h, func() = sha256(outputs));
    func shaAmounts() : [Nat8] = once(
      shaAmounts_,
      func h = shaAmounts_ := ?h,
      func() = sha256(spent.map<TxOutput.TxOutput, [Nat8]>(func(o) = le64(o.amount))),
    );
    func shaScriptPubKeys() : [Nat8] = once(
      shaScriptPubKeys_,
      func h = shaScriptPubKeys_ := ?h,
      func() = sha256(spent.map<TxOutput.TxOutput, [Nat8]>(func(o) = Script.toBytes(o.scriptPubKey))),
    );
    func hashPrevouts() : [Nat8] = once(hashPrevouts_, func h = hashPrevouts_ := ?h, func() = sha256([shaPrevouts()]));
    func hashSequence() : [Nat8] = once(hashSequence_, func h = hashSequence_ := ?h, func() = sha256([shaSequences()]));
    func hashOutputs() : [Nat8] = once(hashOutputs_, func h = hashOutputs_ := ?h, func() = sha256([shaOutputs()]));

    func singleOutput(i : Nat) : [Nat8] {
      switch singleOutput_ {
        case (?(j, h)) if (j == i) return h;
        case null {};
      };
      let h = sha256([outputs[i]]);
      singleOutput_ := ?(i, h);
      h;
    };

    func blanked(zeroSequence : Bool) : [[Nat8]] {
      switch (if zeroSequence blankedNoSequence_ else blanked_) {
        case (?b) b;
        case null {
          let b = Array.tabulate<[Nat8]>(
            inputCount,
            func j = ([outpoints[j], [0x00], if zeroSequence ZERO_SEQUENCE else sequences[j]] : [[Nat8]]).flatten(),
          );
          if zeroSequence blankedNoSequence_ := ?b else blanked_ := ?b;
          b;
        };
      };
    };

    func allOutputs() : [Nat8] {
      switch allOutputs_ {
        case (?b) b;
        case null {
          let b = [ByteUtils.writeVarint(outputCount), outputs.flatten()].flatten();
          allOutputs_ := ?b;
          b;
        };
      };
    };

    func index(txInputIndex : Nat32) : Nat {
      let i = txInputIndex.toNat();
      if (i >= inputCount) Runtime.trap("Input index out of range.");
      i;
    };

    /// The legacy signature hash (Core's `SignatureHash` for
    /// `SigVersion::BASE`) of input `txInputIndex`, for bare scripts such
    /// as P2PKH and for P2SH. `scriptCode` is the script being executed
    /// (the scriptPubKey, or the redeem script for P2SH) from just after
    /// the last executed `OP_CODESEPARATOR`, or the whole script if none
    /// was executed. Any `OP_CODESEPARATOR`s left in it are removed.
    /// `sigHashType` is the full 32-bit hash type, appended as is.
    ///
    /// Supports every hash type: `SIGHASH_ALL`, `SIGHASH_NONE` and
    /// `SIGHASH_SINGLE`, each with or without `SIGHASH_ANYONECANPAY`. For
    /// `SIGHASH_SINGLE` without a matching output it returns `0x01`
    /// followed by 31 zero bytes, as Core does (a value, not a hash).
    public func legacy(txInputIndex : Nat32, scriptCode : Script.Script, sigHashType : Types.SighashType) : [Nat8] {
      let i = index(txInputIndex);
      let base = sigHashType & 0x1f;
      let anyoneCanPay = sigHashType & Types.SIGHASH_ANYONECANPAY != 0;
      let single = base == Types.SIGHASH_SINGLE;
      let none = base == Types.SIGHASH_NONE;
      if (single and i >= outputCount) return ONE;
      let code = Script.toBytes(
        scriptCode.filter(func(instruction : Script.Instruction) : Bool = instruction != #opcode(#OP_CODESEPARATOR))
      );
      let d = Sha256.new(#sha256);
      d.writeArray(version);
      if (anyoneCanPay) {
        d.writeArray([0x01]);
        d.writeArray(outpoints[i]);
        d.writeArray(code);
        d.writeArray(sequences[i]);
      } else {
        let others = blanked(single or none);
        d.writeArray(ByteUtils.writeVarint(inputCount));
        for (j in Nat.range(0, inputCount)) {
          if (j == i) {
            d.writeArray(outpoints[j]);
            d.writeArray(code);
            d.writeArray(sequences[j]);
          } else {
            d.writeArray(others[j]);
          };
        };
      };
      if (none) {
        d.writeArray([0x00]);
      } else if (single) {
        d.writeArray(ByteUtils.writeVarint(i + 1));
        for (_ in Nat.range(0, i)) d.writeArray(NULL_OUTPUT);
        d.writeArray(outputs[i]);
      } else {
        d.writeArray(allOutputs());
      };
      d.writeArray(locktime);
      d.writeArray(le32(sigHashType));
      d.sumDouble().toArray();
    };

    /// The BIP143 signature hash of input `txInputIndex`, for SegWit v0
    /// inputs: P2WPKH, P2WSH, and both wrapped in P2SH. `amount` is the
    /// value of the output being spent. `scriptCode` is written as is,
    /// with its length and any `OP_CODESEPARATOR`s: for P2WPKH use
    /// `p2wpkhScriptCode`, for P2WSH the witness script (from after the
    /// last executed `OP_CODESEPARATOR`). `sigHashType` is the full 32-bit
    /// hash type; every combination is supported.
    public func segwitV0(
      txInputIndex : Nat32,
      scriptCode : Script.Script,
      amount : Types.Satoshi,
      sigHashType : Types.SighashType,
    ) : [Nat8] {
      let i = index(txInputIndex);
      let base = sigHashType & 0x1f;
      let anyoneCanPay = sigHashType & Types.SIGHASH_ANYONECANPAY != 0;
      let single = base == Types.SIGHASH_SINGLE;
      let none = base == Types.SIGHASH_NONE;
      let d = Sha256.new(#sha256);
      d.writeArray(version);
      d.writeArray(if (anyoneCanPay) ZERO32 else hashPrevouts());
      d.writeArray(if (anyoneCanPay or single or none) ZERO32 else hashSequence());
      d.writeArray(outpoints[i]);
      d.writeArray(Script.toBytes(scriptCode));
      d.writeArray(le64(amount));
      d.writeArray(sequences[i]);
      d.writeArray(
        if (not single and not none) hashOutputs() else if (single and i < outputCount) sha256([singleOutput(i)]) else ZERO32
      );
      d.writeArray(locktime);
      d.writeArray(le32(sigHashType));
      d.sumDouble().toArray();
    };

    /// The BIP341 signature hash of input `txInputIndex` (Core's
    /// `SignatureHashSchnorr`): for a key path spend with `leaf = null`, or
    /// for a tapscript spend with BIP342's extension in `leaf`.
    ///
    /// `sigHashType` is the signature's hash-type byte, `0x00`
    /// (`SIGHASH_DEFAULT`, a 64-byte signature) when it has none. `annex`
    /// is the witness's annex, including its leading `0x50` byte.
    ///
    /// Returns `null` where Core fails, and on invalid input:
    /// - the `Cache` has no `spent` outputs, or not one per input;
    /// - `sigHashType` is not `0x00`, `0x01`–`0x03` or `0x81`–`0x83`;
    /// - `SIGHASH_SINGLE` without an output at `txInputIndex`;
    /// - `annex` doesn't start with `0x50`;
    /// - `leaf.leafHash` doesn't have 32 bytes.
    public func taproot(txInputIndex : Nat32, sigHashType : Nat8, annex : ?[Nat8], leaf : ?Leaf) : ?[Nat8] {
      let i = index(txInputIndex);
      if (spent.size() != inputCount) return null;
      if (not (sigHashType <= 0x03 or (sigHashType >= 0x81 and sigHashType <= 0x83))) return null;
      let outputType : Nat8 = if (sigHashType == 0x00) 0x01 else sigHashType & 0x03;
      let anyoneCanPay = sigHashType & 0x80 != 0;
      if (outputType == 0x03 and i >= outputCount) return null;
      let annexHash = switch annex {
        case null null;
        case (?a) {
          if (a.size() == 0 or a[0] != 0x50) return null;
          ?sha256([ByteUtils.writeVarint(a.size()), a]);
        };
      };
      switch leaf {
        case (?{ leafHash }) if (leafHash.size() != 32) return null;
        case null {};
      };
      let d = Sha256.new(#sha256);
      d.writeArray(TAPSIGHASH_TAG);
      d.writeArray(TAPSIGHASH_TAG);
      d.writeArray([0x00, sigHashType]); // epoch, hash type
      d.writeArray(version);
      d.writeArray(locktime);
      if (not anyoneCanPay) {
        d.writeArray(shaPrevouts());
        d.writeArray(shaAmounts());
        d.writeArray(shaScriptPubKeys());
        d.writeArray(shaSequences());
      };
      if (outputType == 0x01) d.writeArray(shaOutputs());
      let extFlag : Nat8 = if (leaf == null) 0 else 1;
      let annexPresent : Nat8 = if (annexHash == null) 0 else 1;
      d.writeArray([extFlag * 2 + annexPresent]); // spend_type
      if (anyoneCanPay) {
        d.writeArray(outpoints[i]);
        d.writeArray(spent[i].toBytes());
        d.writeArray(sequences[i]);
      } else {
        d.writeArray(le32(txInputIndex));
      };
      switch annexHash { case (?h) d.writeArray(h); case null {} };
      if (outputType == 0x03) d.writeArray(singleOutput(i));
      switch leaf {
        case (?{ leafHash; codesepPos }) {
          d.writeArray(leafHash);
          d.writeArray([0x00]); // key_version
          d.writeArray(le32(codesepPos));
        };
        case null {};
      };
      ?d.sum().toArray();
    };
  };
};
