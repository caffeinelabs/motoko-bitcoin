[![mops](https://oknww-riaaa-aaaam-qaf6a-cai.raw.ic0.app/badge/mops/bitcoin)](https://mops.one/bitcoin)
[![documentation](https://oknww-riaaa-aaaam-qaf6a-cai.raw.ic0.app/badge/documentation/bitcoin)](https://mops.one/bitcoin/docs)

# Algorithms for Bitcoin Integration in Motoko

Requires the [`mops`](https://docs.mops.one/quick-start) package manager for Motoko.

## Installation

```sh
mops add bitcoin
```

## Usage

Base58:

```motoko
import Base58 "mo:bitcoin/Base58";

let encoded : Text = Base58.encode([0x00, 0x01, 0x02]);
assert Base58.decodeOpt(encoded) == ?[0x00, 0x01, 0x02];

```

Base58Check:

```motoko
import Base58Check "mo:bitcoin/Base58Check";

let encoded : Text = Base58Check.encode([0x00, 0x01, 0x02]);
assert Base58Check.decode(encoded) == ?[0x00, 0x01, 0x02];

```

HMAC:

```motoko
import Hmac "mo:bitcoin/Hmac";

let key : [Nat8] = [0x01, 0x02, 0x03];

// HMAC-SHA256
let hmacSha256 : Hmac.Hmac = Hmac.sha256(key);
hmacSha256.writeArray([0x04, 0x05]);
var result : Blob = hmacSha256.sum();

// HMAC-SHA512
let hmacSha512 : Hmac.Hmac = Hmac.sha512(key);
hmacSha512.writeArray([0x04, 0x05]);
result := hmacSha512.sum();

// HMAC with a custom hash function
let hmacCustom : Hmac.Hmac = Hmac.new(
  key,
  {
    blockSize = 64;
    create = func() : Hmac.Digest {
      {
        writeArray = func(_data : [Nat8]) { /* process input */ };
        sum = func() : Blob = "" /* compute the hash */;
      };
    };
  },
);
hmacCustom.writeArray([0x04, 0x05]);
result := hmacCustom.sum();

```

An `Hmac` is one-shot: after `sum()`, further calls trap. Create a new one for
the next HMAC.

RIPEMD160:

```motoko
import Ripemd160 "mo:bitcoin/Ripemd160";

let digest = Ripemd160.Digest();
digest.write([0x01, 0x02]);
digest.write([0x03, 0x04]);
let result : [Nat8] = digest.sum();

// One-shot
assert Ripemd160.hash([0x01, 0x02, 0x03, 0x04]) == result;

```

EC:

```motoko
import Jacobi "mo:bitcoin/ec/Jacobi";
import Affine "mo:bitcoin/ec/Affine";
import Curves "mo:bitcoin/ec/Curves";

// Get secp256k1 curve parameters.
let secp256k1 : Curves.Curve = Curves.secp256k1;
let Fp = secp256k1.Fp;

// Create affine point on the secp256k1 curve
let basePointAffine : Affine.Point = #point(Fp(secp256k1.gx), Fp(secp256k1.gy), secp256k1);
// Convert to Jacobi point
let basePointJacobi : Jacobi.Point = Jacobi.fromAffine(basePointAffine);

// Scalar multiplication
let mul1 = Jacobi.mul(basePointJacobi, 1234);
let mul2 = Jacobi.mulBase(1234, Curves.secp256k1);

assert Jacobi.isEqual(mul1, mul2);

```

BIP32:

```motoko
import Bip32 "mo:bitcoin/Bip32";

let rootKey : ?Bip32.ExtendedPublicKey = Bip32.parse("xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8", null);

// Derive a child key and serialize it as an xpub
let derived : ?Text = do ? {
  rootKey!.derivePath(#text "m/1/2/3")!.serialize();
};
assert derived != null;

```

Bech32:

```motoko
import Bech32 "mo:bitcoin/Bech32";

let encoded : Text = Bech32.encode("bc", [0x00, 0x01, 0x02], #BECH32);
let decoded = Bech32.decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");

```

SegWit:

```motoko
import Segwit "mo:bitcoin/Segwit";

// A version-0 witness program of 20 bytes (P2WPKH)
let program : Segwit.WitnessProgram = {
  version = 0;
  program = [0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6];
};
let address = Segwit.encode("bc", program);
let decoded = Segwit.decode("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");

```

ECDSA signature check as Bitcoin Core does it (`CPubKey::Verify`): a key in
any encoding Core accepts, a DER signature parsed as laxly as Core does, and
the 32-byte signature hash, not hashed again:

```motoko
import Ecdsa "mo:bitcoin/ecdsa/Ecdsa";

let publicKey : [Nat8] = [/* 33 or 65 bytes */];
let signature : Blob = "" /* DER, without the sighash type byte */;
let sighash : [Nat8] = [/* 32 bytes */];
let valid : Bool = Ecdsa.verifyBitcoin(signature, publicKey, sighash);

```

Signature hashes of every input of a transaction, for any hash type: one
`Sighash.Cache` per transaction hashes the data that all inputs share once.
Taproot needs every spent output; legacy and SegWit v0 don't:

```motoko
import Sighash "mo:bitcoin/bitcoin/Sighash";
import Transaction "mo:bitcoin/bitcoin/Transaction";
import TxOutput "mo:bitcoin/bitcoin/TxOutput";

func sighashes(tx : Transaction.Transaction, spent : [TxOutput.TxOutput]) {
  let cache = Sighash.Cache(tx, spent);
  // Taproot key path, SIGHASH_DEFAULT: null for an invalid hash type.
  let taproot : ?[Nat8] = cache.taproot(0, 0x00, null, null);
  // SegWit v0 (BIP143), P2WPKH, SIGHASH_ALL.
  let segwit : [Nat8] = cache.segwitV0(1, Sighash.p2wpkhScriptCode(/* 20-byte key hash */ []), spent[1].amount, 0x01);
  // Legacy, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY.
  let legacy : [Nat8] = cache.legacy(2, spent[2].scriptPubKey, 0x83);
};

```

## Testing

Run all tests:

```sh
mops test
```

## Benchmarks

Benchmark files are under the `bench/` directory and cover encoding
(Base58/Base58Check/Bech32), hashing and HMAC, BIP32 derivation, EC arithmetic,
ECDSA and BIP340 Schnorr verification, and Bitcoin transaction building and
sighash. They use the `bench-helper` mops package.

Run all benchmarks locally:

```sh
mops bench
```

Since 0.2.2 the benchmarks are compiled with the moc version pinned in
`mops.toml` and optimized with the `wasm-opt` post-pass (`[optimize]` in
`mops.toml`). Their numbers are therefore not comparable with those of earlier
versions: the difference comes from the measurement setup, not from a change in
the code.

Compared with 0.2.2, version 0.3.1 verifies an ECDSA signature on secp256k1
in 47.8M instructions instead of 246.3M (5.1 times faster) and derives a BIP32
path of depth 5 in 142.1M instead of 737.2M (5.2 times faster). On secp256r1,
verification takes 87.2M instead of 253.0M (2.9 times faster).
[`bench/OPTIMIZATIONS.md`](https://github.com/caffeinelabs/motoko-bitcoin/blob/main/bench/OPTIMIZATIONS.md) lists what each
optimization delivered.

## Development

Format the code with:

```bash
mops format
npx -y prettier --write '**/*.{json,md}'
```

## Releasing

To release a new version:

1. Open a PR that bumps `version` in the `[package]` section of `mops.toml` and
   adds a matching `## [x.y.z]` section to `CHANGELOG.md`.
2. Merge the PR. The `Release tag` workflow tags the merge commit as `vx.y.z`
   and creates the GitHub release from the changelog section.
3. The tag push starts the `Publish on Mops` workflow, which publishes the
   package to [Mops](https://mops.one/bitcoin).

For details, including how to publish an existing tag again, see
[`RELEASING.md`](https://github.com/caffeinelabs/motoko-bitcoin/blob/main/RELEASING.md).
