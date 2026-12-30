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
| `src/sets/v0.1.0.ts` | Rebuilds the `v0.1.0` single-proof vectors in memory |
| `src/reproduce.ts` | Compares the rebuilt `v0.1.0` files with a directory or Git reference |

## Run

```
cd tools/vectors/generator
bun install --frozen-lockfile
bun x tsc --noEmit
bun test
```

`bun install` gets the packages from the network. `bun x tsc --noEmit` checks the types of each file in `src/` and `tests/` with the settings of `tsconfig.json`, and it writes no file. `bun test` runs the tests in `tests/`.

The job `generator` of the workflow `.github/workflows/vectors.yml` runs these commands on each pull request and on each push to `main`, with bun 1.4.4.
