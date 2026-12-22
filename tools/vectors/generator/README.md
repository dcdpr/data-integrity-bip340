# Vector generator

This folder holds the generator of the test vectors of this specification. The generator is TypeScript, and it runs with [bun](https://bun.sh/).

The generator implements the algorithms of `bip340-rdfc-2025` and `bip340-jcs-2025` step by step, from primitives only: BIP340 (`@noble/curves`), SHA-256 (`@noble/hashes`), base58 (`@scure/base`), JCS (`canonicalize`), and RDFC-1.0 (`jsonld`). It imports no implementation of a cryptosuite. Thus its results are an independent check of such implementations. `package.json` and `bun.lock` pin each package version.

## Files

| File | Content |
|------|---------|
| `src/suite.ts` | Create Proof and Verify Proof: the common algorithms of VC Data Integrity 1.1 with the parameters, the Signature Function, the Verification Function, and the `@context` rule of this specification |
| `src/proof-sets.ts` | Proof sets and proof chains: the input document of each proof |
| `src/keys.ts` | Multikey encoding of secp256k1 keys, and `did:key` verification methods |
| `src/contexts.ts` | A JSON-LD document loader for the pinned contexts of `tools/vectors/contexts/` |
| `src/jsonld.d.ts` | Types for the package `jsonld`, which has no type declarations |
| `src/fileset.ts` | A vector set as a list of files, and the reference of a compare |
| `src/sets/v0.2.0.ts` | The vector set `v0.2.0`: the documents, the keys, the cases, and the expected result of each case |
| `src/generate.ts` | Write the set `v0.2.0`, or compare it with its folder |
| `src/sets/v0.1.0.ts` | The vector set of `v0.1.0`, as definitions of the generator |
| `src/reproduce.ts` | The reproduce check |

## Run

```
cd tools/vectors/generator
bun install --frozen-lockfile
bun x tsc --noEmit
bun src/generate.ts --check
bun src/reproduce.ts --ref 1202bcc2bb879f98d94bfd1fd38ca11a98e1e065
```

`bun install` gets the packages from the network. `bun x tsc --noEmit` checks the types of each file in `src/` with the settings of `tsconfig.json`, and it writes no file. The 2 last commands make no network request: the JSON-LD contexts come from `tools/vectors/contexts/`, and the generator compares the SHA-256 digest of each context with `manifest.json`.

The job `generator` of the workflow `.github/workflows/vectors.yml` runs these commands on each pull request and on each push to `main`, with bun 1.4.4. It runs the 2 last commands with no network.

## The vector set `v0.2.0`

`src/sets/v0.2.0.ts` defines the set, and `TestVectors/v0.2.0/` holds its files. `TestVectors/v0.2.0/README.md` gives the files and the members of `manifest.json`. The generator makes that file too.

Each byte of the set comes from the definitions: the documents, the secret keys (test keys), the proof options, and the `aux_rand` of each signature. Each public key is computed from its secret key. Thus 2 runs give the same bytes.

The definitions state the expected result of each case. The generator runs Verify Proof on each case, and a result that differs from the stated result is a failed check. For each `bip340-jcs-2025` case with one proof, the generator also runs the Verify Proof algorithm of the specification text at `v0.1.0`, and the manifest marks each case where the 2 results differ.

Options of `src/generate.ts`:

- No option: write the set to `TestVectors/v0.2.0/`. The command deletes no file. A file of the folder that is not a file of the set is shown as `OTHER`, and it is a difference.
- `--check`: write no file. Build the set, and compare each file with the folder, byte for byte.
- `--out <dir>`: use that folder in place of `TestVectors/v0.2.0/`.

Exit code 0: each check passes, and the folder is equal to the set. Exit code 1: a failed check (then the command writes no file) or a difference.

Expected last line:

```
RESULT PASS: 245 checks PASS, 0 FAIL; 0 differences between the set and the folder
```

To add a case, change `src/sets/v0.2.0.ts`, run `bun src/generate.ts`, and commit the definition and the files together.

## The reproduce check of `v0.1.0`

Options of `src/reproduce.ts`:

- `--ref <commit or tag>`: the reference is `TestVectors/` at that git commit. Each file of that commit must be a file of the set.
- `--reference-dir <dir>`: the reference is that directory. The default is `TestVectors/` of this repository. A file of the directory that is not a file of the set is shown as `OTHER`. It is not a difference.
- `--write <dir>`: also write the built set below that directory.

Exit code 0: no difference and no failed check. Exit code 1: a difference or a failed check.

The 40 files of `TestVectors/` at `v0.1.0` (commit `1202bcc2bb879f98d94bfd1fd38ca11a98e1e065`) are a frozen reference. The generator does not change them. The check builds each file again, and it compares the result with the reference, byte for byte.

Expected last line:

```
RESULT PASS: 40 files of the set: 5 input, 25 computed and equal, 10 equal with a signature of the reference; 0 differences; 16 checks PASS, 0 FAIL
```

The check puts each file in one of 3 classes:

- `INPUT` (5 files): data that the generator takes as given. These are the document (`unsigned.json`), the secret keys (`keyPair.json`, `proof-set-chain/multiKeyPairs.json`), and the 2 `aux_rand` values (`randomAuxHexDataInt.txt`, `randomAuxHexJCS.txt`).
- `EQUAL` (25 files): each byte is computed from the inputs and from the definitions in `src/sets/v0.1.0.ts`. These are all other files of `bip340-rdfc-2025/` and `bip340-jcs-2025/`, and the 4 proof options files of `proof-set-chain/`.
- `EQUAL-REF` (10 files): the file is computed, but it holds a signature that the generator cannot compute. The generator takes the signature from the reference, verifies it, and builds the file with it.

### Signatures that the generator cannot reproduce

The 4 signatures of the proof set and the proof chain have an `aux_rand` that is not known. The files of `v0.1.0` do not give it, and each signature differs from BIP340 Sign with an `aux_rand` of 32 bytes `00` and of 32 bytes `FF`. BIP340 Sign gives a different valid signature for each `aux_rand`. Thus the generator cannot compute the bytes of these signatures. Each of the 4 signatures verifies.

| Signature | Key pair | Files that hold it for the first time |
|-----------|----------|---------------------------------------|
| P1 | `keyPair1` | `proofSetConfigSigned1.json`, `signedProofSet1.json` |
| P2 | `keyPair2` | `proofSetConfigSigned2.json`, `signedProofSet2.json` |
| P3 | `keyPair3` | `proofChainConfigSigned1.json`, `proofChainTempDoc1.json`, `signedProofChain1.json` |
| P4 | `keyPair4` | `proofChainConfigSigned2.json`, `proofChainTempDoc2.json`, `signedProofChain2.json` |

`proofChainTempDoc1.json` holds P1 and P2, and `proofChainTempDoc2.json` holds P3. Thus the message of P3 and the message of P4 also depend on signatures of the reference.

### Known defect that the set keeps

The published public Multikey of `keyPair1`, `keyPair3`, and `keyPair4` starts with the key byte `02`, but the secret key gives a point with an odd Y (`03`). The X coordinate is correct, so the signatures verify. The verification methods of the `v0.1.0` files use the published value. To build the same bytes, `src/sets/v0.1.0.ts` reads the public Multikey of each key pair from the reference. It computes the key from the secret key only to check the X coordinate and to show the defect (checks `K-PUBLIC`).
