/// Signature hash test vectors:
/// - BIP143's examples (https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki):
///   native P2WPKH, P2SH-P2WPKH, native P2WSH with OP_CODESEPARATOR, the
///   P2SH-P2WSH 6-of-6 with all six hash types, and the first "No
///   FindAndDelete" example. `scriptCode` is without its length prefix.
/// - BIP341's key path spending vectors
///   (https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json),
///   with one output changed; see `bip341.tx`.

module {
  public type Bip143 = {
    name : Text;
    tx : Text;
    index : Nat32;
    scriptCode : Text;
    amount : Nat64;
    hashType : Nat32;
    sigHash : Text;
  };

  public let bip143 : [Bip143] = [
    { name = "Native P2WPKH"; tx = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"; index = 1; scriptCode = "76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac"; amount = 600000000; hashType = 0x01; sigHash = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670" },
    { name = "P2SH-P2WPKH"; tx = "0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a54770100000000feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000"; index = 0; scriptCode = "76a91479091972186c449eb1ded22b78e40d009bdf008988ac"; amount = 1000000000; hashType = 0x01; sigHash = "64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6" },
    { name = "Native P2WSH"; tx = "0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000"; index = 1; scriptCode = "21026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac"; amount = 4900000000; hashType = 0x03; sigHash = "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391" },
    { name = "Native P2WSH"; tx = "0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000"; index = 1; scriptCode = "210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac"; amount = 4900000000; hashType = 0x03; sigHash = "fef7bd749cce710c5c052bd796df1af0d935e59cea63736268bcbe2d2134fc47" },
    { name = "Native P2WSH"; tx = "0100000002e9b542c5176808107ff1df906f46bb1f2583b16112b95ee5380665ba7fcfc0010000000000ffffffff80e68831516392fcd100d186b3c2c7b95c80b53c77e77c35ba03a66b429a2a1b0000000000ffffffff0280969800000000001976a914de4b231626ef508c9a74a8517e6783c0546d6b2888ac80969800000000001976a9146648a8cd4531e1ec47f35916de8e259237294d1e88ac00000000"; index = 0; scriptCode = "0063ab68210392972e2eb617b2388771abe27235fd5ac44af8e61693261550447a4c3e39da98ac"; amount = 16777215; hashType = 0x83; sigHash = "e9071e75e25b8a1e298a72f0d2e9f4f95a0f5cdf86a533cda597eb402ed13b3a" },
    { name = "Native P2WSH"; tx = "0100000002e9b542c5176808107ff1df906f46bb1f2583b16112b95ee5380665ba7fcfc0010000000000ffffffff80e68831516392fcd100d186b3c2c7b95c80b53c77e77c35ba03a66b429a2a1b0000000000ffffffff0280969800000000001976a914de4b231626ef508c9a74a8517e6783c0546d6b2888ac80969800000000001976a9146648a8cd4531e1ec47f35916de8e259237294d1e88ac00000000"; index = 1; scriptCode = "68210392972e2eb617b2388771abe27235fd5ac44af8e61693261550447a4c3e39da98ac"; amount = 16777215; hashType = 0x83; sigHash = "cd72f1f1a433ee9df816857fad88d8ebd97e09a75cd481583eb841c330275e54" },
    { name = "P2SH-P2WSH"; tx = "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000"; index = 0; scriptCode = "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae"; amount = 987654321; hashType = 0x01; sigHash = "185c0be5263dce5b4bb50a047973c1b6272bfbd0103a89444597dc40b248ee7c" },
    { name = "P2SH-P2WSH"; tx = "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000"; index = 0; scriptCode = "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae"; amount = 987654321; hashType = 0x02; sigHash = "e9733bc60ea13c95c6527066bb975a2ff29a925e80aa14c213f686cbae5d2f36" },
    { name = "P2SH-P2WSH"; tx = "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000"; index = 0; scriptCode = "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae"; amount = 987654321; hashType = 0x03; sigHash = "1e1f1c303dc025bd664acb72e583e933fae4cff9148bf78c157d1e8f78530aea" },
    { name = "P2SH-P2WSH"; tx = "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000"; index = 0; scriptCode = "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae"; amount = 987654321; hashType = 0x81; sigHash = "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e" },
    { name = "P2SH-P2WSH"; tx = "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000"; index = 0; scriptCode = "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae"; amount = 987654321; hashType = 0x82; sigHash = "781ba15f3779d5542ce8ecb5c18716733a5ee42a6f51488ec96154934e2c890a" },
    { name = "P2SH-P2WSH"; tx = "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000"; index = 0; scriptCode = "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b14862c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b56ae"; amount = 987654321; hashType = 0x83; sigHash = "511e8e52ed574121fc1b654970395502128263f62662e076dc6baf05c2e6a99b" },
    { name = "No FindAndDelete"; tx = "010000000169c12106097dc2e0526493ef67f21269fe888ef05c7a3a5dacab38e1ac8387f14c1d000000ffffffff0101000000000000000000000000"; index = 0; scriptCode = "ad4830450220487fb382c4974de3f7d834c1b617fe15860828c7f96454490edd6d891556dcc9022100baf95feb48f845d5bfc9882eb6aeefa1bc3790e39f59eaa46ff7f15ae626c53e01"; amount = 200000; hashType = 0x01; sigHash = "71c9cd9b2869b9c70b01b1f0360c148f42dee72297db312638df136f43311f23" },
  ];

  public let bip341 = {
    // The vectors' transaction, with output 1's 32-byte random script
    // (not decodable by `Script`) replaced by OP_RETURN. Only the hashes
    // that don't commit to output 1 are checked: `usesOutput1` marks the others.
    tx = "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb00000000016a0065cd1d";
    spent : [{ scriptPubKey : Text; amount : Nat64 }] = [
      { scriptPubKey = "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"; amount = 420000000 },
      { scriptPubKey = "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"; amount = 462000000 },
      { scriptPubKey = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"; amount = 294000000 },
      { scriptPubKey = "5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e"; amount = 504000000 },
      { scriptPubKey = "512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605"; amount = 630000000 },
      { scriptPubKey = "00147dd65592d0ab2fe0d0257d571abf032cd9db93dc"; amount = 378000000 },
      { scriptPubKey = "512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831"; amount = 672000000 },
      { scriptPubKey = "5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5"; amount = 546000000 },
      { scriptPubKey = "512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220"; amount = 588000000 },
    ];
    hashAmounts = "58a6964a4f5f8f0b642ded0a8a553be7622a719da71d1f5befcefcdee8e0fde6";
    hashOutputs = "a2e6dab7c1f0dcd297c8d61647fd17d821541ea69c3cc37dcbad7f90d4eb4bc5";
    hashPrevouts = "e3b33bb4ef3a52ad1fffb555c0d82828eb22737036eaeb02a235d82b909c4c3f";
    hashScriptPubkeys = "23ad0f61ad2bca5ba6a7693f50fce988e17c3780bf2b1e720cfbb38fbdd52e21";
    hashSequences = "18959c7221ab5ce9e26c3cd67b22c24f8baa54bac281d8e6b05e400e6c3a957e";
    inputs : [{ index : Nat32; hashType : Nat8; usesOutput1 : Bool; sigHash : Text }] = [
      { index = 0; hashType = 0x03; usesOutput1 = false; sigHash = "2514a6272f85cfa0f45eb907fcb0d121b808ed37c6ea160a5a9046ed5526d555" },
      { index = 1; hashType = 0x83; usesOutput1 = true; sigHash = "325a644af47e8a5a2591cda0ab0723978537318f10e6a63d4eed783b96a71a4d" },
      { index = 3; hashType = 0x01; usesOutput1 = true; sigHash = "bf013ea93474aa67815b1b6cc441d23b64fa310911d991e713cd34c7f5d46669" },
      { index = 4; hashType = 0x00; usesOutput1 = true; sigHash = "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef" },
      { index = 6; hashType = 0x02; usesOutput1 = false; sigHash = "15f25c298eb5cdc7eb1d638dd2d45c97c4c59dcaec6679cfc16ad84f30876b85" },
      { index = 7; hashType = 0x82; usesOutput1 = false; sigHash = "cd292de50313804dabe4685e83f923d2969577191a3e1d2882220dca88cbeb10" },
      { index = 8; hashType = 0x81; usesOutput1 = true; sigHash = "cccb739eca6c13a8a89e6e5cd317ffe55669bbda23f2fd37b0f18755e008edd2" },
    ];
  };

  /// Taproot signature hashes of `bip341`'s transaction and spent outputs
  /// for inputs 1 and 3, every hash type, with and without the annex
  /// `0x50deadbeef`, for a key path (`codesepPos = null`) and for a
  /// tapscript with the leaf hash `taprootLeafHash` and the given
  /// OP_CODESEPARATOR position. Computed by research-ag/bitcoin-primitives'
  /// Sighash (commit c63b95e), which passes BIP341's vectors and Bitcoin
  /// Core's script tests. `null` where Core fails: SIGHASH_SINGLE on
  /// input 3, which has no matching output.
  public let taprootAnnex : [Nat8] = [0x50, 0xde, 0xad, 0xbe, 0xef];
  public let taprootLeafHash : [Nat8] = [1, 8, 15, 22, 29, 36, 43, 50, 57, 64, 71, 78, 85, 92, 99, 106, 113, 120, 127, 134, 141, 148, 155, 162, 169, 176, 183, 190, 197, 204, 211, 218];
  public let taproot : [{ index : Nat32; hashType : Nat8; annex : Bool; codesepPos : ?Nat32; sigHash : ?Text }] = [
    { index = 1; hashType = 0x00; annex = false; codesepPos = null; sigHash = ?"34f9cddf3db2e065fe6642bef291269c73b412da72edda51839eeb340aa4e867" },
    { index = 1; hashType = 0x00; annex = false; codesepPos = ?4294967295; sigHash = ?"9a98573165b9fac03af497de76a9e1f84f83933d89e788d686eacec4b41a2695" },
    { index = 1; hashType = 0x00; annex = false; codesepPos = ?3; sigHash = ?"0a90e7a16e009270e1908396f606fc73ed2fb5fb681d572ed2f3208870f00fe5" },
    { index = 1; hashType = 0x00; annex = true; codesepPos = null; sigHash = ?"6c180c4c263755a8555d27d052e0c3bd5182615d46aa18bbd5115eaa5337ce91" },
    { index = 1; hashType = 0x00; annex = true; codesepPos = ?4294967295; sigHash = ?"e06afa89c8f096dfe2fbf186c0aee5bdf2c4319fcc3622dd8c6db90fc88e26f6" },
    { index = 1; hashType = 0x00; annex = true; codesepPos = ?3; sigHash = ?"f5d31c34dd4ebceefe42486386b8b65ca249ed26e876746124c6c9ed2ff44a5b" },
    { index = 1; hashType = 0x01; annex = false; codesepPos = null; sigHash = ?"7bc53780637257b6c669a79b13c4b55705ac485ad4262e5b41d49a87e64c2f86" },
    { index = 1; hashType = 0x01; annex = false; codesepPos = ?4294967295; sigHash = ?"db64958ba49fe4b49e46f7c416a5940eb8fc54e3eda398f0ccccec62e7e0ef35" },
    { index = 1; hashType = 0x01; annex = false; codesepPos = ?3; sigHash = ?"9422e4ae72746ffcb5a5bdd58bcc06c940b6dc3a52715690182327ede4102619" },
    { index = 1; hashType = 0x01; annex = true; codesepPos = null; sigHash = ?"5639e842b69ddf760b92800c577920a9a03c0a86b2ef0cc2fdf55f8e24a0ef9b" },
    { index = 1; hashType = 0x01; annex = true; codesepPos = ?4294967295; sigHash = ?"a39e845468e7abd67f402a9aabeb03d409e9b5c64d859d303b436acc7178e023" },
    { index = 1; hashType = 0x01; annex = true; codesepPos = ?3; sigHash = ?"3d3e9412cef043221a3952d592f5bcd61d59ec87b67d1cfa1bd898cb760deb53" },
    { index = 1; hashType = 0x02; annex = false; codesepPos = null; sigHash = ?"eea9c8fd60964ff328ab3e2f7866f788c627cd28337db75bf6225fcee47c5938" },
    { index = 1; hashType = 0x02; annex = false; codesepPos = ?4294967295; sigHash = ?"5ff3a2d861c99fec37e4cbe8adc39f9c1edf6d1dc15a8cc45939449740ee513d" },
    { index = 1; hashType = 0x02; annex = false; codesepPos = ?3; sigHash = ?"12c89dfb3530e3576d6df08a53919d3d5e3499b1259f08391c61bdf232a68975" },
    { index = 1; hashType = 0x02; annex = true; codesepPos = null; sigHash = ?"e3c8e8e7e5d6760bf696011975d24118dc321762132305d59f92a0812723d51c" },
    { index = 1; hashType = 0x02; annex = true; codesepPos = ?4294967295; sigHash = ?"d19b3b2c83360c206a073e8c2cdac89f38e0aa635efe44c1b559cf31a7c8027a" },
    { index = 1; hashType = 0x02; annex = true; codesepPos = ?3; sigHash = ?"aa8da9320c4fd108d82c3faf0033cf33b1f05959230b7ea9b94b1f6e780dd122" },
    { index = 1; hashType = 0x03; annex = false; codesepPos = null; sigHash = ?"4c84c993fc2f111492e96b683199bc3d33b2d765c4891411d1ee6273a2b4b38d" },
    { index = 1; hashType = 0x03; annex = false; codesepPos = ?4294967295; sigHash = ?"274c0f12a3308f7fb9628892ea1fbcf2456dd91d476e5b5d4815a0019267369b" },
    { index = 1; hashType = 0x03; annex = false; codesepPos = ?3; sigHash = ?"309405eeea9c24be74a3ee1bf005e2101bf7edb7f1b927f45b97c9d936409a0a" },
    { index = 1; hashType = 0x03; annex = true; codesepPos = null; sigHash = ?"f55c743856eeced139493fdb3755cf5ef372c4fe4ac2a4d4e65f615743fd8955" },
    { index = 1; hashType = 0x03; annex = true; codesepPos = ?4294967295; sigHash = ?"db14ac359a1afcfef0ed6256f3fdf629dd697a135dd29640fe35808ff54f66eb" },
    { index = 1; hashType = 0x03; annex = true; codesepPos = ?3; sigHash = ?"8146f917fa99a675026b237503a6c00ed5f8f4ce672872afc229535ec4226e34" },
    { index = 1; hashType = 0x81; annex = false; codesepPos = null; sigHash = ?"e7959c9f35283b85913eada183ee4a3d682ed347356dafa42ed0cd8c6a620ca9" },
    { index = 1; hashType = 0x81; annex = false; codesepPos = ?4294967295; sigHash = ?"0d0269774e46bdd557f56061e1649811b6ec225009f651813307c064bdb93c95" },
    { index = 1; hashType = 0x81; annex = false; codesepPos = ?3; sigHash = ?"f79c19091a73205c48e0def66257113920977bdbce03bef13103dabde240628f" },
    { index = 1; hashType = 0x81; annex = true; codesepPos = null; sigHash = ?"bd109a5292a36d7515fa3d0811a0c735809ab6b949b794797d6a411e32973467" },
    { index = 1; hashType = 0x81; annex = true; codesepPos = ?4294967295; sigHash = ?"4753a30915568e63b2618189385e8a8f67d5038514516220d3a52472af82ecfb" },
    { index = 1; hashType = 0x81; annex = true; codesepPos = ?3; sigHash = ?"086307ef776072e6cb7ec53756d78f2b8225219ddd4fa9a362bbeca7d374158f" },
    { index = 1; hashType = 0x82; annex = false; codesepPos = null; sigHash = ?"f220f69bf55fe50ba3231c9144da5fa79b544d944c9c0b7232f6aec9c73484ee" },
    { index = 1; hashType = 0x82; annex = false; codesepPos = ?4294967295; sigHash = ?"24394ce1a72f807c089a8ba77600297cdd19951315f3e15e8e0117bf8539d036" },
    { index = 1; hashType = 0x82; annex = false; codesepPos = ?3; sigHash = ?"7e558fc9a382761f80a309c0ab50011c5b7c5dd7f48e8c2e174dbb5936e2a1d2" },
    { index = 1; hashType = 0x82; annex = true; codesepPos = null; sigHash = ?"55cc039c46cd80f91b08f2e69078bd13560deb849089127c0a64aeb188b07156" },
    { index = 1; hashType = 0x82; annex = true; codesepPos = ?4294967295; sigHash = ?"2dfcedf498e19b23d693ee35141088839bc76acb687b549ff4e0a14c379667f7" },
    { index = 1; hashType = 0x82; annex = true; codesepPos = ?3; sigHash = ?"4b2f1f4401b4300410b08dd162fbb86b0578193ae809d9458290e6eba3defbe4" },
    { index = 1; hashType = 0x83; annex = false; codesepPos = null; sigHash = ?"67725483880e24dc127e57c8289fa30c47994e8426a23ab2292a3dc9a5f57977" },
    { index = 1; hashType = 0x83; annex = false; codesepPos = ?4294967295; sigHash = ?"f1f8b78798ee69ecc568c69d60f0c9f9a9170b068033b98e52d50a8cabc915a0" },
    { index = 1; hashType = 0x83; annex = false; codesepPos = ?3; sigHash = ?"36118aec39b4ed66bb042cfac0f6cbcac732ce743ccafd8498742ac9944bd4eb" },
    { index = 1; hashType = 0x83; annex = true; codesepPos = null; sigHash = ?"6a690e04545acb67df81ff0fe87cc21cf442bae17683ac53bccc34bb1e4e7902" },
    { index = 1; hashType = 0x83; annex = true; codesepPos = ?4294967295; sigHash = ?"d74243e4e97a88fe9bce52ec335cb2a7152651babc0c99833a6bc4a2637cbffd" },
    { index = 1; hashType = 0x83; annex = true; codesepPos = ?3; sigHash = ?"ce550179fadf8feca7f4a8c706293318b903005003f2297df03ace6413e5c3b9" },
    { index = 3; hashType = 0x00; annex = false; codesepPos = null; sigHash = ?"98fa17404066a4808811a367ac3bb8364ec96614e62fbf38c1a2bf8c873adf89" },
    { index = 3; hashType = 0x00; annex = false; codesepPos = ?4294967295; sigHash = ?"86842db60828a7334801abf6679df8ccbaba7b15e251489ea1e7d2855b638478" },
    { index = 3; hashType = 0x00; annex = false; codesepPos = ?3; sigHash = ?"5692146f080e5b7c3d15d62f8ff12082d1b1084c14a436f2876c838e8132a5a2" },
    { index = 3; hashType = 0x00; annex = true; codesepPos = null; sigHash = ?"6f67d0fc5cb7e54678a0ff54b4ebb2255ec6df0a5c7b9993422e5de1adc1251d" },
    { index = 3; hashType = 0x00; annex = true; codesepPos = ?4294967295; sigHash = ?"0a7c644ace5fe9f5e01654da1d08acebc2cf5c6a18666dd1449011de25fc3008" },
    { index = 3; hashType = 0x00; annex = true; codesepPos = ?3; sigHash = ?"d91defd647c599a85e1a1fd70a06156a2268132414f74b8401f3b14838d8d88f" },
    { index = 3; hashType = 0x01; annex = false; codesepPos = null; sigHash = ?"ee9b36f90339c97d391f0c27b4c99455701a22573977cb74d23afb56bd500b5d" },
    { index = 3; hashType = 0x01; annex = false; codesepPos = ?4294967295; sigHash = ?"98736a499c8a2d0c5a8038b531c9fbd87fadc7d934cba57902d425e5cf2eb5c9" },
    { index = 3; hashType = 0x01; annex = false; codesepPos = ?3; sigHash = ?"8db4c82a7ae6f1d9e7940eaf0d1897539566bec5edff366d0daf50fc27bf0b09" },
    { index = 3; hashType = 0x01; annex = true; codesepPos = null; sigHash = ?"09a81611dcd0296566ae87388de7b0dbd3aac2784d4969078bf18354cddd43c5" },
    { index = 3; hashType = 0x01; annex = true; codesepPos = ?4294967295; sigHash = ?"8e9f0e68da1703e56a72032f52160e0da604d6177e58f0bc33d105978f51b298" },
    { index = 3; hashType = 0x01; annex = true; codesepPos = ?3; sigHash = ?"8eb20b8a768b15d89220e259f20ffb80dc9d5693ef546c1b1617209b93a4bc34" },
    { index = 3; hashType = 0x02; annex = false; codesepPos = null; sigHash = ?"d9c5ed7d63cca90a4eb9cc47c90cc22480a5faa683eb87e2dffeda4b12429644" },
    { index = 3; hashType = 0x02; annex = false; codesepPos = ?4294967295; sigHash = ?"fe12db8d5436baddb63e3735e9ed9c865d7bde1a7aa5a1d6e8882a62d3bb5ad3" },
    { index = 3; hashType = 0x02; annex = false; codesepPos = ?3; sigHash = ?"17e9e9d6a03fc8f4fa6d7fd699796d97dbc4c56faf98ee8f673c011558185dc3" },
    { index = 3; hashType = 0x02; annex = true; codesepPos = null; sigHash = ?"6b28daf5cbd6efcf501c2414e83ee5bed0f1d9a6035867a8c26720bcaf9bbca6" },
    { index = 3; hashType = 0x02; annex = true; codesepPos = ?4294967295; sigHash = ?"99b9d1a691e7ab58bed807ee999e79d585b021db7c0021da858c35fb69334203" },
    { index = 3; hashType = 0x02; annex = true; codesepPos = ?3; sigHash = ?"2cbf3aa86cb3138b516411e9136f06329f83a8e8a5c4fa290b86ccbc38d135ec" },
    { index = 3; hashType = 0x03; annex = false; codesepPos = null; sigHash = null },
    { index = 3; hashType = 0x03; annex = false; codesepPos = ?4294967295; sigHash = null },
    { index = 3; hashType = 0x03; annex = false; codesepPos = ?3; sigHash = null },
    { index = 3; hashType = 0x03; annex = true; codesepPos = null; sigHash = null },
    { index = 3; hashType = 0x03; annex = true; codesepPos = ?4294967295; sigHash = null },
    { index = 3; hashType = 0x03; annex = true; codesepPos = ?3; sigHash = null },
    { index = 3; hashType = 0x81; annex = false; codesepPos = null; sigHash = ?"e63c8c929c2bb591e59d6981cac22dfca7868719465458f9d18af01e902d05c6" },
    { index = 3; hashType = 0x81; annex = false; codesepPos = ?4294967295; sigHash = ?"f9972adff7e605c461cae721dbcfb9fc289e200f55cd651af7223a998d346f9e" },
    { index = 3; hashType = 0x81; annex = false; codesepPos = ?3; sigHash = ?"dc47a64129523bdefd2300f904bdffacd7379158c50e558bf818bf8e86b372e1" },
    { index = 3; hashType = 0x81; annex = true; codesepPos = null; sigHash = ?"e8831a42951f37b99274f456163270378b264cb2264c046cb196b144a692760f" },
    { index = 3; hashType = 0x81; annex = true; codesepPos = ?4294967295; sigHash = ?"4addca9d23053113eb41455cc261d78a5a0b7b911a0a7c21e9e47b5836038f1e" },
    { index = 3; hashType = 0x81; annex = true; codesepPos = ?3; sigHash = ?"6ce2e582f432a5563f9ff0c0838192dc4b293915953f032dde25ff44828f7c83" },
    { index = 3; hashType = 0x82; annex = false; codesepPos = null; sigHash = ?"d7b2e0f63a2b27566495d2fea114c2700b84379e39a77aca44d37ec1bb320903" },
    { index = 3; hashType = 0x82; annex = false; codesepPos = ?4294967295; sigHash = ?"4e849793d61902172d0ade157b3b25a6aa57af243481c447c8c1314658b52ffe" },
    { index = 3; hashType = 0x82; annex = false; codesepPos = ?3; sigHash = ?"f1070c42398794b4bec81110d68ad3f2a9d87867ffa7a9e9dc083fa24a8616f9" },
    { index = 3; hashType = 0x82; annex = true; codesepPos = null; sigHash = ?"0c369c20e0593cd4d4e2002d46d5a36170e118efb6d4e02e7ee5ced21dd4245b" },
    { index = 3; hashType = 0x82; annex = true; codesepPos = ?4294967295; sigHash = ?"bf52839e285ac5c646eb15aa4fd7fab1580cd378d385f051fc1219c5756007a6" },
    { index = 3; hashType = 0x82; annex = true; codesepPos = ?3; sigHash = ?"eef77e508744fb0da717e6c35b4ad805ceca2fbbb4e5518223d891a9970b0d26" },
    { index = 3; hashType = 0x83; annex = false; codesepPos = null; sigHash = null },
    { index = 3; hashType = 0x83; annex = false; codesepPos = ?4294967295; sigHash = null },
    { index = 3; hashType = 0x83; annex = false; codesepPos = ?3; sigHash = null },
    { index = 3; hashType = 0x83; annex = true; codesepPos = null; sigHash = null },
    { index = 3; hashType = 0x83; annex = true; codesepPos = ?4294967295; sigHash = null },
    { index = 3; hashType = 0x83; annex = true; codesepPos = ?3; sigHash = null },
  ];
};
