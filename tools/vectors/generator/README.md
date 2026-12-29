# Vector generator

This folder holds the generator of the test vectors of this specification. The generator is TypeScript, and it runs with [bun](https://bun.sh/) 1.4.0 or later. Earlier versions cannot read `bun.lock`.

## Files

| File | Content |
|------|---------|
| `src/suite.ts` | Create Proof: the common algorithms of VC Data Integrity 1.1 with the parameters, the Signature Function, and the `@context` rule of this specification |
| `src/keys.ts` | Multikey encoding of secp256k1 keys, and `did:key` verification methods |
| `src/contexts.ts` | A JSON-LD document loader for the pinned contexts of `tools/vectors/contexts/` |
| `src/jsonld.d.ts` | Types for the package `jsonld`, which has no type declarations |

## Run

```
cd tools/vectors/generator
bun install --frozen-lockfile
bun x tsc --noEmit
```

`bun install` gets the packages from the network. `bun x tsc --noEmit` checks the types of each file in `src/` with the settings of `tsconfig.json`, and it writes no file.

The job `generator` of the workflow `.github/workflows/vectors.yml` runs these commands on each pull request and on each push to `main`, with bun 1.4.4.
