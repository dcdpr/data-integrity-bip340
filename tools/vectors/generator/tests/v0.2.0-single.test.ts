import { expect, test } from 'bun:test';
import { sha256 } from '@noble/hashes/sha2.js';
import { resolve } from 'node:path';
import { pinnedDocumentLoader } from '../src/contexts.ts';
import { keyPairFromSecret, retrievePublicKeyBytes } from '../src/keys.ts';
import { JCS, PURPOSE, RDFC, TYPE } from '../src/sets/common.ts';
import { buildV020 } from '../src/sets/v0.2.0.ts';
import { bip340Signer, createProof } from '../src/suite.ts';
import { type Json, concat, hex, unhex, utf8 } from '../src/util.ts';

const singles: [name: string, document: string, key: string, fill?: number][] = [
  ['even-key', 'credential', 'key1', 0x00],
  ['odd-key', 'credential', 'key2', 0xff],
  ['no-created', 'credential', 'key1'],
  ['non-ascii', 'credential-non-ascii', 'key2'],
  ['parity-byte', 'credential', 'key2'],
  ['minimal', 'credential-minimal', 'key1'],
];

test('replay the single proofs from the files named in the manifest', async () => {
  const loader = pinnedDocumentLoader(resolve(import.meta.dir, '../../contexts'));
  const { files, checks } = await buildV020(loader);
  const bytes = new Map(files.map(f => [f.path, f.bytes]));
  const read = (path: string) => {
    const data = bytes.get(path);
    if(!data) throw new Error(`missing file: ${path}`);
    return data;
  };
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const json = (path: string) => JSON.parse(decoder.decode(read(path)));
  const manifest = json('manifest.json');
  const { keys } = json(manifest.keys);

  for(const [tag, suite] of Object.entries({ rdfc: RDFC, jcs: JCS })) {
    for(const [name, document, key, fill] of singles) {
      const id = `${tag}-${name}`;
      const entry = manifest.cases.find((c: Json) => c.id === id);
      expect(entry, id).toMatchObject({ cryptosuite: suite, verified: true });
      expect(checks.find(c => c.id === `V-RESULT:${id}`)?.ok, id).toBe(true);
      const input = entry.create;
      expect(input.document).toBe(`documents/${document}.json`);
      expect(input.key).toBe(key);
      const doc = json(input.document);
      if(name === 'minimal') expect(doc['@context']).toEqual(['https://www.w3.org/ns/credentials/v2']);
      const options = json(input.options);
      const { verificationMethod, ...fields } = options;
      const pair = keyPairFromSecret(keys[key].secretKeyMultibase);
      expect(keys[key].publicKey).toBe(hex(pair.publicKey));
      expect(pair.evenY).toBe(key === 'key1');
      const publicKey = pair.publicKey.slice();
      if(name === 'parity-byte') publicKey[0] = 0x02;
      expect(retrievePublicKeyBytes(verificationMethod)).toEqual(publicKey);
      expect(fields).toEqual({
        type: TYPE, cryptosuite: suite, proofPurpose: PURPOSE,
        ...(name === 'no-created' ? {} : { created: '2025-01-01T00:00:00Z' }),
      });
      const aux = unhex(input.auxRand);
      expect(aux).toEqual(fill === undefined ? sha256(utf8(`aux_rand of v0.2.0/${id}`)) : new Uint8Array(32).fill(fill));
      const signer = bip340Signer(new Map([[verificationMethod, pair.secretKey]]), aux);
      const { proof, trace } = await createProof(doc, options, signer, loader);
      expect(json(entry.secured)).toEqual({ ...doc, proof });

      const transformed = read(input.transformedDocument);
      const config = read(input.canonicalProofConfig);
      if(name === 'non-ascii') expect(decoder.decode(transformed)).toContain('e\u0301 and \u00e9');
      expect(transformed).toEqual(utf8(trace.transformedDocument));
      expect(config).toEqual(utf8(trace.canonicalProofConfig));
      const proofHash = sha256(config), docHash = sha256(transformed);
      const hashData = concat(proofHash, docHash);
      expect(json(input.trace)).toEqual({
        proofConfig: trace.proofConfig, proofConfigHash: hex(proofHash), transformedDocumentHash: hex(docHash),
        hashData: hex(hashData), m: hex(sha256(hashData)), auxRand: input.auxRand,
        proofBytes: hex(trace.proofBytes), proofValue: proof.proofValue,
      });
    }
  }
}, 60_000);
