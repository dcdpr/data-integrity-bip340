# Vector generator

This folder holds the generator of the test vectors of this specification. The generator is TypeScript, and it runs with [bun](https://bun.sh/) 1.4.0 or later. Earlier versions cannot read `bun.lock`.

The generator implements the algorithms of `bip340-rdfc-2025` and `bip340-jcs-2025` step by step, from primitives only: BIP340 (`@noble/curves`), SHA-256 (`@noble/hashes`), base58 (`@scure/base`), JCS (`canonicalize`), and RDFC-1.0 (`jsonld`). It imports no implementation of a cryptosuite. Thus its results are an independent check of such implementations. `package.json` and `bun.lock` pin each package version.

## Files

| File | Content |
|------|---------|
| `src/suite.ts` | Create Proof and Verify Proof: the common algorithms of VC Data Integrity 1.1 with the parameters, the Signature Function, the Verification Function, and the `@context` rule of this specification |
| `src/proof-sets.ts` | Proof sets and proof chains: the input document of each proof |
| `src/keys.ts` | Multikey encoding of secp256k1 keys, and `did:key` verification methods |
| `src/contexts.ts` | A JSON-LD document loader for the pinned contexts of `tools/vectors/contexts/` |
| `src/jsonld.d.ts` | Types for the package `jsonld`, which has no type declarations |
| `src/fileset.ts` | Vector files, reference readers, and byte-for-byte comparison |
| `src/sets/common.ts` | Check type and proof constants shared by the vector sets |
| `src/sets/v0.2.0.ts` | Builds `keys.json`, four unsigned documents and `manifest.json` in memory without reading `TestVectors/`. The `cases` array is empty. |
| `src/generate.ts` | Writes the set `v0.2.0` to a folder, or compares it with one |
| `src/sets/v0.1.0.ts` | Rebuilds the `v0.1.0` single proofs, proof set, and chain in memory |
| `src/reproduce.ts` | Compares the rebuilt `v0.1.0` files with a directory or Git reference |

## Run

If a shallow clone lacks the `v0.1.0` commit, run `git fetch --no-tags --depth=1 origin refs/tags/v0.1.0` first.

```
cd tools/vectors/generator
bun install --frozen-lockfile
bun x tsc --noEmit
bun test
bun src/reproduce.ts --ref 1202bcc2bb879f98d94bfd1fd38ca11a98e1e065
```

`bun install` gets the packages from the network. `bun x tsc --noEmit` checks the types of each file in `src/` and `tests/` with the settings of `tsconfig.json`, and it writes no file. `bun test` runs the tests in `tests/`. The last command makes no network request: the JSON-LD contexts come from `tools/vectors/contexts/`, and the check compares the SHA-256 digest of each context with `manifest.json`.

The job `generator` of the workflow `.github/workflows/vectors.yml` runs these commands on each pull request and on each push to `main`, with bun 1.4.4. It runs the last command with no network.

## The reproduce check of `v0.1.0`

Options of `src/reproduce.ts`:

- `--ref <commit or tag>`: compare paths and bytes with `TestVectors/` at that revision. Missing or changed outputs and extra files count as differences.
- `--reference-dir <dir>`: compare with a directory instead (default: this repository’s `TestVectors/`). Extra files in the directory are reported as `OTHER`, not as differences.

Exit codes: 0 if the comparison and checks pass, 1 for differences or failed checks, and 2 if the options or the reference cannot be used. If any of the 5 inputs or 4 signed proof configurations is missing, the build stops with exit code 2.

The 40 files in `TestVectors/` at `v0.1.0` (commit `1202bcc2bb879f98d94bfd1fd38ca11a98e1e065`) are the frozen reference. The check compares each file byte for byte without changing the reference.

Expected last line:

```
RESULT PASS: 40 files of the set: 5 input, 25 computed and equal, 10 equal with a signature of the reference; 0 differences; 16 checks PASS, 0 FAIL
```

The check puts each file in one of 3 classes:

- `INPUT` (5 files): data that the generator takes as given. These are the document (`unsigned.json`), the key pairs (`keyPair.json`, `proof-set-chain/multiKeyPairs.json`), and the 2 `aux_rand` values (`randomAuxHexDataInt.txt`, `randomAuxHexJCS.txt`).
- `EQUAL` (25 files): each byte is computed from the inputs and from the definitions in `src/sets/v0.1.0.ts`. These are all other files of `bip340-rdfc-2025/` and `bip340-jcs-2025/`, and the 4 proof options files of `proof-set-chain/`.
- `EQUAL-REF` (10 files): the file is computed, but it holds a signature that the generator cannot compute. The generator takes the signature from the reference, verifies it, and builds the file with it.

### Signatures that the generator cannot reproduce

`v0.1.0` does not record `aux_rand` for P1 through P4. For each proof, the check confirms that neither 32 bytes of `00` nor 32 bytes of `FF` reproduce its signature. It reads the published signature from the signed proof configuration and verifies it against the rebuilt input document.

| Signature | Key pair | Files that contain the signature (under `proof-set-chain/`) |
|-----------|----------|-------------------------------------------------------------|
| P1 | `keyPair1` | `proofSetConfigSigned1.json`, `signedProofSet1.json`, `signedProofSet2.json`, `proofChainTempDoc1.json`, `signedProofChain1.json`, `signedProofChain2.json` |
| P2 | `keyPair2` | `proofSetConfigSigned2.json`, `signedProofSet2.json`, `proofChainTempDoc1.json`, `signedProofChain1.json`, `signedProofChain2.json` |
| P3 | `keyPair3` | `proofChainConfigSigned1.json`, `signedProofChain1.json`, `proofChainTempDoc2.json`, `signedProofChain2.json` |
| P4 | `keyPair4` | `proofChainConfigSigned2.json`, `signedProofChain2.json` |

P3 signs `proofChainTempDoc1.json`, which includes P1 and P2. P4 signs `proofChainTempDoc2.json`, which includes only P3. The input to each chain proof therefore depends on earlier signatures from the reference.

### Known defect that the set keeps

For `keyPair1`, `keyPair3`, and `keyPair4`, the published compressed public key has prefix `02`; the key derived from the secret key has odd Y and prefix `03`. The X coordinates match, so the parity error does not affect BIP340 verification. The generator checks the X coordinate and prefix (`K-PUBLIC`) but uses the published Multikey in each verification method to preserve the `v0.1.0` bytes.
