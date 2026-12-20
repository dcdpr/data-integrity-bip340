# Test vectors, set `v0.2.0`

This folder holds test vectors of the cryptosuites `bip340-rdfc-2025` and `bip340-jcs-2025`. The vector generator in `tools/vectors/generator/` makes each file of this folder, this file too. Do not edit a file here. Change `src/sets/v0.2.0.ts` of the generator, and run the generator again.

The set has 54 cases: 30 with the result `verified` true, and 24 with the result `verified` false. It has 26 signatures and 169 files.

## Make the set again

```
cd tools/vectors/generator
bun install --frozen-lockfile
bun src/generate.ts --check
```

`--check` builds the set and compares each file with this folder, byte for byte. With no option, `src/generate.ts` writes the set to this folder. The generator makes no network request: the JSON-LD contexts come from `tools/vectors/contexts/`.

## Files

| File | Content |
|------|---------|
| `manifest.json` | One entry for each case |
| `keys.json` | The 4 key pairs. These are test keys, and each secret key is public |
| `documents/` | The documents with no proof |
| `cases/<id>/secured.json` | The secured document of the case: the input of Verify Proof |
| `cases/<id>/options.json` | The proof options: an input of Create Proof |
| `cases/<id>/inputDocument.json` | For a proof with `previousProof`: the document that the proof signs |
| `cases/<id>/transformedDocument.txt` | The canonical document |
| `cases/<id>/canonicalProofConfig.txt` | The canonical proof configuration |
| `cases/<id>/trace.json` | The other values of the Create Proof run |

A JSON file has an indent of 2 spaces and a line feed at the end. All files are UTF-8, and some have text that is not ASCII. A `.txt` file holds exactly the bytes of the hash input, and the generator adds no line feed to it. Thus the RDFC-1.0 text ends with a line feed, and the JCS text does not.

Each public key of `keys.json` is computed from its secret key. `key1` and `key3` have an even Y coordinate, and `key2` and `key4` have an odd Y coordinate.

## Members of a case in `manifest.json`

| Member | Meaning |
|--------|---------|
| `id` | The name of the case, and of its folder in `cases/` |
| `cryptosuite` | The cryptosuite of the case |
| `purpose` | What the case shows |
| `secured` | The file with the secured document |
| `verified` | The result that Verify Proof must give for `secured`. For a document with more than one proof, `verified` is true only if each proof verifies |
| `proofs` | For a document with more than one proof: the result of each proof, in the order of the `proof` list |
| `create` | For a case that Create Proof makes: the inputs and the values of the run (see below) |
| `derivedFrom`, `change` | For a case that changes the secured document of another case: the id of that case, and the change |
| `error` | For `verified` false: the step of Verify Proof that fails (`step`), and the cause (`cause`) |
| `verifiedEarlierText` | See "Results of the earlier text" |

Members of `create`:

| Member | Meaning |
|--------|---------|
| `document` | The file with the document that the proof signs |
| `options` | The file with the proof options |
| `key` | The key pair of `keys.json` whose secret key signs |
| `auxRand` | The auxiliary random data `a` of BIP340 Sign (32 bytes, hexadecimal) |
| `transformedDocument`, `canonicalProofConfig` | The files with the 2 canonical texts |
| `trace` | The file with the other values of the run |
| `addedTo` | For a proof of a set or a chain: the case whose secured document gets this proof |

Create Proof with `document`, `options`, the secret key of `key`, and `auxRand` gives the proof of `secured`, byte for byte. An implementation that cannot set the auxiliary random data cannot make the same signature. Its signature is valid if it verifies.

Members of `trace.json`, with the names of the specification:

| Member | Meaning |
|--------|---------|
| `proofConfig` | The proof configuration |
| `proofConfigHash` | SHA-256 of the canonical proof configuration (32 bytes) |
| `transformedDocumentHash` | SHA-256 of the canonical document (32 bytes) |
| `hashData` | `proofConfigHash` and then `transformedDocumentHash` (64 bytes) |
| `m` | The BIP340 message: SHA-256 of `hashData` (32 bytes) |
| `auxRand` | The auxiliary random data of BIP340 Sign (32 bytes) |
| `proofBytes` | The signature (64 bytes) |
| `proofValue` | The base58-btc Multibase text of `proofBytes` |

Each byte value is lowercase hexadecimal text.

## Cases with the result `verified` false

A verifier must not give `verified` true for such a case. The member `error.step` names the step that fails in the generator. The specification does not give an error type for each failure, so the manifest gives none.

## Results of the earlier text

For each `bip340-jcs-2025` case with one proof, the generator also runs the Verify Proof algorithm of the specification text at `v0.1.0`. That algorithm makes the proof configuration from the proof as received, so a proof with no `@context` member gives another hash input. If its result is not the value of `verified`, the case has the member `verifiedEarlierText` with that result. A verifier that implements the earlier text gives that result.
