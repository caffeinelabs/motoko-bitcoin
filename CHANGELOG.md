# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add the `Schnorr` module (`mo:bitcoin/schnorr/Schnorr`), BIP340 Schnorr
  signature verification for Taproot: `decodePublicKey()` (x-only keys),
  `decodeSignature()`, `verify()` and `verifyBytes()`. About 53M instructions
  per signature.
- Add ECDSA verification exactly as Bitcoin Core's `CPubKey::Verify` does it,
  for Bitcoin script interpreters: `Ecdsa.verifyBitcoin()` decodes the key
  with the new `Publickey.decodeBitcoin()` (compressed, uncompressed and
  hybrid keys, coordinates below p) and the signature with the new
  `Der.decodeSignatureLax()` (Core's lax DER parser), then verifies with the
  new `Ecdsa.verifyHash()`, which takes the 32-byte signature hash instead of
  hashing a message. About 47M instructions per signature, plus 5M for a
  compressed key. `Ecdsa.verify()` is now SHA-256 followed by
  `verifyHash()`, with no change in behavior.
- Add the `Sighash` module (`mo:bitcoin/bitcoin/Sighash`), signature hashes
  of every hash type as Bitcoin Core computes them: `Sighash.Cache` computes
  legacy (`legacy()`, with the SIGHASH_SINGLE bug), SegWit v0 (BIP143,
  `segwitV0()`) and Taproot (BIP341/342, `taproot()`, with an annex and a
  tapscript leaf, and each input's own spent output) hashes, and hashes the
  data that the inputs share once per transaction. Signing all inputs of a
  100-input Taproot transaction takes 18.6M instructions instead of 585.3M
  with `createTaprootKeySpendSignatureHash()`, and of a legacy one 145.2M
  instead of 608.1M with `createP2pkhSignatureHash()`.
- Add the `version` and `locktime` fields to `Transaction`.

### Changed

- Speed up `Base58.encode()` (21–57% fewer instructions for 10- to 128-byte
  inputs) and `Base58.decode()` (15–49%), and with them Base58Check, with up to
  43% less heap.
- `Base58.decodeOpt()` decodes in one pass instead of checking the alphabet
  first; `Base58.decode()` now wraps it.
- Speed up Bech32 and SegWit addresses: `Segwit.encode()` takes 89% fewer
  instructions and `Segwit.decode()` 69% fewer, `Bech32.encode()` 71–78%
  and `Bech32.decode()` 62–72%, with 70–92% less heap. `Segwit.encode()` no
  longer decodes the address it produces to check it.

### Fixed

- `Base58Check.decode()` returns `null` instead of trapping on a character
  outside the Base58 alphabet. So does `Bip32.parse()`, which also returns
  `null` instead of trapping when the Base58Check payload is shorter than 78
  bytes.

### Fixed

- `Address.scriptPubKey()`, and with it `Bitcoin.buildTransaction()`, built
  `OP_1 <program>` for every SegWit address, so a P2WPKH or P2WSH destination
  became a version 1 output that anyone could spend or no one could. It now
  builds `OP_n <program>` for witness version `n`.
- `P2tr.makeScriptFromP2trKeyAddress()` returns an error for SegWit addresses
  that aren't P2TR instead of a version 1 script.

## [0.3.1] - 2026-12-03

### Added

- Add `Field.mulMod()`, modular multiplication with Barrett reduction, and
  `Field.modulus()`, which builds the `Field.Modulus` it takes.

### Changed

- Speed up RIPEMD-160 (`Ripemd160.hash()` and `Digest`): 34–51% fewer
  instructions, about 50% fewer for 1 KiB inputs.
- Speed up elliptic-curve operations on curves other than secp256k1, such as
  secp256r1 (ECDSA verification −38.5%).
- Speed up multiplication of points other than the secp256k1 generator
  (secp256k1: `Jacobi.mul()` −9.0%, `Jacobi.mulAdd()` −4.5%, ECDSA verification
  −4.7%).

## [0.3.0] - 2026-11-26

### Added

- Add `Jacobi.mulAdd()`, which computes `a * P1 + b * P2` faster than two
  separate multiplications.
- Add `Numbers.toWnaf()`, which computes width-`w` NAF digits.
- Add the `Curves.Glv` type with the GLV endomorphism parameters of secp256k1.

### Changed

- Speed up elliptic-curve operations: ~5x on secp256k1, ~2x on secp256r1.
- Require moc 1.6.0 or later, which `core` 2.7.1 already requires.
- Update `core` from `2.6.2` to `2.7.1`.
- Update `sha2` from `0.3.0` to `0.3.4`.
- **Breaking:** `Curves.Curve` has a new field `glv : ?Glv`. Code that
  constructs its own `Curve` values must add it (`glv = null` keeps the
  previous scalar multiplication).
- **Breaking:** `Der.decodeSignature()` rejects non-strict DER (negative or
  non-minimal integers), as Bitcoin does since BIP66.

### Fixed

- Document that `Jacobi` doesn't support curves with an even number of
  points: on them, its arithmetic can return wrong points.
- Document that `Ecdsa.verify()` accepts high-S signatures, which Bitcoin's
  standardness rules and libsecp256k1 reject.

## [0.2.2] - 2026-10-16

### Changed

- Update `core` from `2.6.0` to `2.6.2`.
- Update `sha2` from `0.1.14` to `0.3.0`.
- Update README.

## [0.2.1] - 2026-07-12

### Added

- Add `isBase58Alphabet()` and `decodeOpt()` to `Base58.mo`.
- Make the `EcdsaProxy` type in `bitcoin/Bitcoin.mo` public.

### Changed

- Update `core` from `2.5.0` to `2.6.0`.
- Optimize `Ripemd160` ([#20](https://github.com/caffeinelabs/motoko-bitcoin/pull/20)).
- **Breaking:** `Jacobi.fromNat()` now returns `Point` instead of `?Point`.

### Fixed

- **Breaking:** `Ripemd160` and `Hmac` Digests now assert that no more data is written after calling `sum()`.
- Make `Bech32.decode()` accept all-numeric input.
- Avoid trap in `Base58Check.decode()` on short input.
- Check for invalid input in `Wif.decode()` and `Segwit.encode()`.
- Make non-trapping: `Address.addressFromText()`, `Address.scriptPubKey()`, `P2pkh.decodeAddress()`, `P2pkh.makeScript()`, `Bitcoin.buildTransaction()`, `Wif.decode()`.

## [0.2.0] - 2026-04-22

### Changed

- Optimize (de)serializations in `Bech32`, `Base58`, `Segwit`.
- **Breaking:** Add length assertions inside `Bech32.encode()`.
- Migrate code from `base` to `core`.

### Removed

- **Breaking:** Remove redundant `toBytes` function in `bitcoin/TxOutput.mo` (use class method instead).

### Fixed

- Taproot sighash now uses actual transaction values instead of hardcoded `locktime=0` and `version=2` ([#14](https://github.com/dfinity/motoko-bitcoin/issues/14)).
- **Breaking:** Lowercase character range in `Bech32.mo` was incorrect ([#13](https://github.com/dfinity/motoko-bitcoin/issues/13)).
- **Breaking:** Reject BIP32 paths with double-slashes in `Bip32.mo`.

## [0.1.1]

### Added

- Add `CODEOWNERS`.

### Changed

- Update dependencies: `base`.

### Fixed

- Fix tests and formatting.
