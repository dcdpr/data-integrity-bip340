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
| `src/fileset.ts` | A vector set as a list of files, and the reference of a compare |
| `src/sets/v0.1.0.ts` | The vector set of `v0.1.0`, as definitions of the generator |
| `src/reproduce.ts` | Compares the rebuilt `v0.1.0` files with a directory or Git reference; `--write` exports to a separate new or empty directory |

## Run

```
cd tools/vectors/generator
bun install --frozen-lockfile
bun x tsc --noEmit
```

`bun install` gets the packages from the network. `bun x tsc --noEmit` checks the types of each file in `src/` with the settings of `tsconfig.json`, and it writes no file.

The job `generator` of the workflow `.github/workflows/vectors.yml` runs these commands on each pull request and on each push to `main`, with bun 1.4.4.
