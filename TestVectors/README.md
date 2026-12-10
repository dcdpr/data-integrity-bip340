# Test vectors

This directory holds the test vectors of the Data Integrity BIP340 Cryptosuites specification. The Test Vectors appendix of `index.html` shows most of these files.

The files came from the generator https://github.com/LegReq/bip340-cryptosuite-test-vectors. The commit of the generator that made them is not recorded.

## Check the vectors

The workflow `.github/workflows/vectors.yml` runs the check on each pull request and on each push to `main`. To run the check locally, use Python 3.12:

```sh
python3 -m venv venv
venv/bin/python -m pip install --require-hashes -r tools/vectors/requirements.txt
venv/bin/python -I -B tools/vectors/check.py --root . --known-failures tools/vectors/known-failures.json
```

The check makes no network request. The first lines of `tools/vectors/check.py` describe the assertions and the results.

`tools/vectors/known-failures.json` lists the known defects of these files: the member name `privateKeyMultibase` in the 5 key pairs, 3 key pairs in which the first byte of the public key does not agree with the secret key, the content of `hashDataJCS.txt`, and 4 signatures with no recorded `aux_rand`. Each entry is one defect, with the value that each of its assertions gives now. The check fails if a listed assertion passes, or if it fails with a different value. Thus the change that corrects a defect must remove the entry of that defect.

The `PIN` assertions compare 9 values of the 2025 cryptosuites with the values in `tools/vectors/check.py`. These are the values of the files at commit `1202bcc`. A `PIN` assertion cannot be a known failure. A change to a pinned value needs a new cryptosuite identifier.

## Files

All paths are relative to this directory.

### Shared input

| File | Meaning |
|---|---|
| `unsigned.json` | The unsigned credential. All proofs sign this document. |
| `keyPair.json` | The key pair of the single proofs: a secp256k1 public Multikey and a secret Multikey. |

### Single proofs

| Meaning | bip340-rdfc-2025 | bip340-jcs-2025 |
|---|---|---|
| The canonical form of `unsigned.json`: RDFC-1.0 (N-Quads), or JCS (RFC 8785). | `bip340-rdfc-2025/canonDocDataInt.txt` | `bip340-jcs-2025/canonDocJCS.txt` |
| SHA-256 of the canonical document (`transformedDocumentHash`), hex. | `bip340-rdfc-2025/docHashDataInt.txt` | `bip340-jcs-2025/docHashJCS.txt` |
| The proof configuration, with the `@context` of the document. | `bip340-rdfc-2025/proofConfigDataInt.json` | `bip340-jcs-2025/proofConfigJCS.json` |
| The canonical form of the proof configuration. | `bip340-rdfc-2025/proofCanonDataInt.txt` | `bip340-jcs-2025/proofCanonJCS.txt` |
| SHA-256 of the canonical proof configuration (`proofConfigHash`), hex. | `bip340-rdfc-2025/proofHashDataInt.txt` | `bip340-jcs-2025/proofHashJCS.txt` |
| `proofConfigHash` followed by `transformedDocumentHash` (64 bytes), hex. | `bip340-rdfc-2025/combinedHashDataInt.txt` | `bip340-jcs-2025/combinedHashJCS.txt` |
| `hashData`: SHA-256 of the combined value (32 bytes), hex. This value is the signed message. | `bip340-rdfc-2025/finalHashDataInt.txt` | `bip340-jcs-2025/finalHashJCS.txt` |
| The BIP340 `aux_rand` of the signature, hex. | `bip340-rdfc-2025/randomAuxHexDataInt.txt` | `bip340-jcs-2025/randomAuxHexJCS.txt` |
| The 64-byte BIP340 signature, hex. | `bip340-rdfc-2025/sigHexDataInt.txt` | `bip340-jcs-2025/sigHexJCS.txt` |
| The `proofValue`: `z` and the base58btc encoding of the signature. | `bip340-rdfc-2025/sigBTC58DataInt.txt` | `bip340-jcs-2025/sigBTC58JCS.txt` |
| The signed credential. The `bip340-jcs-2025` proof keeps its `@context`. | `bip340-rdfc-2025/signedDataInt.json` | `bip340-jcs-2025/signedJCS.json` |

`bip340-jcs-2025/hashDataJCS.txt` is a known defect: this file holds the 64-byte combined value, not `hashData`. Its content is equal to `combinedHashJCS.txt`.

### Proof sets and proof chains (bip340-rdfc-2025)

| File | Meaning |
|---|---|
| `proof-set-chain/multiKeyPairs.json` | The 4 key pairs `keyPair1` to `keyPair4`. Known defect: the public keys of `keyPair1`, `keyPair3`, and `keyPair4` start with `0x02`, but each secret key gives a point with an odd Y (`0x03`). The x-coordinate is correct, so the signatures verify. |
| `proof-set-chain/proofSetConfig1.json` | The proof options of proof P1 (set, `keyPair1`). |
| `proof-set-chain/proofSetConfigSigned1.json` | Proof P1 with its `proofValue`. |
| `proof-set-chain/signedProofSet1.json` | The credential with proof P1. |
| `proof-set-chain/proofSetConfig2.json` | The proof options of proof P2 (set, `keyPair2`). |
| `proof-set-chain/proofSetConfigSigned2.json` | Proof P2 with its `proofValue`. |
| `proof-set-chain/signedProofSet2.json` | The credential with the proof set P1 and P2. |
| `proof-set-chain/proofChainConfig1.json` | The proof options of proof P3 (chain, `keyPair3`, `previousProof` P1 and P2). |
| `proof-set-chain/proofChainTempDoc1.json` | The document that P3 signs: the credential with the proofs that `previousProof` names. |
| `proof-set-chain/proofChainConfigSigned1.json` | Proof P3 with its `proofValue`. |
| `proof-set-chain/signedProofChain1.json` | The credential with P1, P2 and P3. |
| `proof-set-chain/proofChainConfig2.json` | The proof options of proof P4 (chain, `keyPair4`, `previousProof` P3). |
| `proof-set-chain/proofChainTempDoc2.json` | The document that P4 signs. |
| `proof-set-chain/proofChainConfigSigned2.json` | Proof P4 with its `proofValue`. |
| `proof-set-chain/signedProofChain2.json` | The credential with P1, P2, P3 and P4. |

### Negative vectors

A verifier must reject each of these 2 signed credentials. The check runs Verify Proof on each file, and the result must equal the `expected` member of the entry in `negative/manifest.json`. The check rejects these 2 files when it decodes `proofValue`, because the Multibase header is not `z`. Thus no BIP340 verifier runs for them. If a vector gets to the signature step, each of the 2 BIP340 verifiers (libsecp256k1 and `reference.py`) must give the expected result, so a `reject` vector fails the check if one verifier accepts it.

| File | Meaning |
|---|---|
| `negative/manifest.json` | The list of the negative vectors. The check reads the `id`, the `file`, and the `expected` result (`accept` or `reject`) of each entry. It does not read the other members. |
| `negative/proofValueBase64url.rdfc.json` | `bip340-rdfc-2025/signedDataInt.json` with a base64url `proofValue` (header `u`) of the same 64 signature bytes. |
| `negative/proofValueBase64url.jcs.json` | `bip340-jcs-2025/signedJCS.json` with a base64url `proofValue` (header `u`) of the same 64 signature bytes. |

These 3 files did not come from the generator: each vector is a copy of the signed credential with the `proofValue` encoded again.

The specification requires the base-58-btc header (`z`) for `proofValue`. The `errorType` of each entry is `pending` until the specification maps each failure to an error type.

## aux_rand of each signature

The check reads this table. It signs each message again with the `aux_rand` of the row, and the new signature must be equal to the published signature, byte for byte. A row with no value makes the reproduction assertion fail.

| Signature | Key | aux_rand (hex) |
|---|---|---|
| `bip340-rdfc-2025/sigHexDataInt.txt` | `keyPair.json` | `FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF` |
| `bip340-jcs-2025/sigHexJCS.txt` | `keyPair.json` | `FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF` |
| `proof-set-chain/proofSetConfigSigned1.json` | `keyPair1` | not known |
| `proof-set-chain/proofSetConfigSigned2.json` | `keyPair2` | not known |
| `proof-set-chain/proofChainConfigSigned1.json` | `keyPair3` | not known |
| `proof-set-chain/proofChainConfigSigned2.json` | `keyPair4` | not known |

The generator did not record the `aux_rand` of the 4 proof set and chain signatures. These signatures verify, but nobody can reproduce them. This is a known failure.
