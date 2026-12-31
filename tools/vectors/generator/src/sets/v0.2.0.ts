/**
 * The vector set `v0.2.0`: the test vectors that this generator defines for `bip340-rdfc-2025` and
 * `bip340-jcs-2025`.
 *
 * Build the set in memory from the definitions below. Derive the public keys from the test secret keys
 * and build the unsigned documents without reading `TestVectors/`.
 *
 * Each case states its expected result. The builder runs Verify Proof on the case, and a different result is a
 * failed check, so `generate.ts` writes nothing.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import type { DocumentLoader } from '../contexts.ts';
import { type SetFile, jsonFile } from '../fileset.ts';
import { type KeyPair, didKeyVerificationMethod, keyPairFromSecret, multibaseEncode } from '../keys.ts';
import { addProof, verifyProofs } from '../proof-sets.ts';
import { bip340Signer } from '../suite.ts';
import { type Bytes, type Json, hex, utf8 } from '../util.ts';
import { type Check, JCS, PURPOSE, RDFC, TYPE } from './common.ts';

export const SET_NAME = 'v0.2.0';

const SUITES = { rdfc: RDFC, jcs: JCS };
const CREATED = '2025-01-01T00:00:00Z';
const V2 = 'https://www.w3.org/ns/credentials/v2';
const EXAMPLES = 'https://www.w3.org/ns/credentials/examples/v2';

/**
 * The secret keys. These are test keys: 32 equal bytes each. Each public key is computed from the secret key,
 * and `evenY` states the parity that the computed key must have.
 */
const KEYS: Record<string, { secretKeyMultibase: string; evenY: boolean }> = {
  key1: { secretKeyMultibase: 'z3vLU8jFufNkg167RhALM8yhnPS1V6vgTnQW7dbZu1S6TsNy', evenY: true },  // 32 bytes 02
  key2: { secretKeyMultibase: 'z3vLU4oxmMuk5hntHbupuqenVWfFEwiUniigZDvuqdPViY4G', evenY: false }, // 32 bytes 01
  key3: { secretKeyMultibase: 'z3vLUCeZ3xqmGJPLZnQqnSJd5GCmjG8t8r6Kg3GDxPUhDChg', evenY: true },  // 32 bytes 03
  key4: { secretKeyMultibase: 'z3vLUGZrCGJmrbgZhsfMDjdYN8yXyRM5oun9ESvt1mXHxY2P', evenY: false }, // 32 bytes 04
};

/** The document of the `v0.1.0` vectors. */
const CREDENTIAL: Json = {
  '@context': [V2, EXAMPLES],
  id: 'urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33',
  type: ['VerifiableCredential', 'AlumniCredential'],
  name: 'Alumni Credential',
  description: 'A minimum viable example of an Alumni Credential.',
  issuer: 'https://vc.example/issuers/5678',
  validFrom: '2023-01-01T00:00:00Z',
  credentialSubject: { id: 'did:example:abcdefgh', alumniOf: 'The School of Examples' },
};
const { '@context': _context, ...CREDENTIAL_NO_CONTEXT } = CREDENTIAL;

const DOCUMENTS: Record<string, Json> = {
  'credential': CREDENTIAL,
  // The text includes 2-, 3- and 4-byte UTF-8 characters. Keep both spellings of é:
  // e followed by a combining acute accent and the single precomposed character.
  'credential-non-ascii': {
    ...CREDENTIAL,
    name: 'Dipl\u00f4me d\u2019ancien \u00e9l\u00e8ve',
    description: 'Za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144. \u5352\u696d\u8a3c\u660e\u66f8 \u{1f393}. e\u0301 and \u00e9 are different text.',
    credentialSubject: { id: 'did:example:abcdefgh', alumniOf: 'H\u00f8gskolen i \u00d8stfold' },
  },
  // Only the credentials v2 context, without the examples context or its terms.
  'credential-minimal': {
    '@context': [V2],
    id: 'urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33',
    type: ['VerifiableCredential'],
    issuer: 'https://vc.example/issuers/5678',
    validFrom: '2023-01-01T00:00:00Z',
    credentialSubject: { id: 'did:example:abcdefgh' },
  },
  // JCS input: the base credential with its `@context` member omitted.
  'credential-no-context': CREDENTIAL_NO_CONTEXT,
};

/** What a case signs, and how. The defaults give the base case: the credential, signed with `key1`. */
type CreateCase = {
  purpose: string;
  /** The name of a document in `DOCUMENTS`. */
  document?: string;
  key?: string;
  /** Repeat this byte 32 times (00 in the base case). Otherwise use SHA-256 of `aux_rand of v0.2.0/<case-id>`. */
  aux?: number;
  /** Proof options to add or replace. The value `undefined` removes one. */
  options?: Json;
};

export type BuiltV020 = { files: SetFile[]; checks: Check[]; cases: Json[] };

const auxOf = (id: string, fill?: number): Bytes =>
  fill === undefined ? sha256(utf8(`aux_rand of ${SET_NAME}/${id}`)) : new Uint8Array(32).fill(fill);

/** The verification method of a key pair, with another first byte in the 33-byte public key data. */
const withFirstByte = (key: KeyPair, byte: number): string =>
  didKeyVerificationMethod(multibaseEncode(Uint8Array.of(0xe7, 0x01, byte, ...key.publicKey.slice(1))));

export async function buildV020(documentLoader: DocumentLoader): Promise<BuiltV020> {
  const files: SetFile[] = [];
  const checks: Check[] = [];
  const cases: Json[] = [];
  const out = (path: string, bytes: Bytes) => { files.push({ path, bytes, cls: 'generated' }); };
  const check = (ok: boolean, id: string, detail: string) => { checks.push({ ok, id, detail }); };

  // ---- Keys and documents.
  const keys: Record<string, KeyPair> = {};
  const keyFile: Json = {};
  for(const [name, def] of Object.entries(KEYS)) {
    const k = keyPairFromSecret(def.secretKeyMultibase);
    keys[name] = k;
    const publicKey = hex(k.publicKey);
    check(k.evenY === def.evenY, `K-PARITY:${name}`, `public key ${publicKey}: expected ${def.evenY ? 'even' : 'odd'} Y, got ${k.evenY ? 'even' : 'odd'} Y`);
    keyFile[name] = {
      secretKeyMultibase: k.secretKeyMultibase,
      publicKeyMultibase: k.publicKeyMultibase,
      verificationMethod: k.verificationMethod,
      secretKey: hex(k.secretKey),
      publicKey,
      evenY: k.evenY,
    };
  }
  out('keys.json', jsonFile({ note: 'Test keys. Each secret key is public. Do not use these keys for another purpose.', keys: keyFile }));
  for(const [name, value] of Object.entries(DOCUMENTS)) out(`documents/${name}.json`, jsonFile(value));

  for(const [tag, suite] of Object.entries(SUITES)) {
    /** Proof options in the member order of the `v0.1.0` vectors. JSON drops the `undefined` members. */
    const optionsOf = (overrides: Json, key = 'key1'): Json => {
      // Reserve the position of id, then omit undefined members before signing, not just when writing JSON.
      const options: Json = {
        type: TYPE, id: undefined, cryptosuite: suite, created: CREATED,
        verificationMethod: keys[key].verificationMethod, proofPurpose: PURPOSE, ...overrides,
      };
      for(const name of Object.keys(options)) {
        if(options[name] === undefined) delete options[name];
      }
      return options;
    };

    /** Add a case to the manifest, and compare its expected result with Verify Proof. */
    const addCase = async (name: string, purpose: string, document: Json, origin: Json) => {
      const id = `${tag}-${name}`;
      const path = `cases/${id}/secured.json`;
      out(path, jsonFile(document));
      const result = await verifyProofs(document, documentLoader);
      check(result.verified, `V-RESULT:${id}`, `Verify Proof gives ${result.verified}`);
      cases.push({ id, cryptosuite: suite, purpose, secured: path, ...origin, verified: true });
    };

    /** Run Create Proof and record its inputs and intermediate values. */
    const create = async (name: string, c: CreateCase) => {
      const { document = 'credential', key = 'key1' } = c;
      const id = `${tag}-${name}`;
      const dir = `cases/${id}`;
      const options = optionsOf(c.options, key);
      const auxRand = auxOf(id, c.aux);
      const signer = bip340Signer(new Map([[options.verificationMethod, keys[key].secretKey]]), auxRand);
      const { proof, trace, securedDocument } = await addProof(DOCUMENTS[document], options, signer, documentLoader);
      out(`${dir}/options.json`, jsonFile(options));
      // The .txt files hold exactly the bytes that are hashed.
      out(`${dir}/transformedDocument.txt`, utf8(trace.transformedDocument));
      out(`${dir}/canonicalProofConfig.txt`, utf8(trace.canonicalProofConfig));
      out(`${dir}/trace.json`, jsonFile({
        proofConfig: trace.proofConfig,
        proofConfigHash: hex(trace.proofConfigHash),
        transformedDocumentHash: hex(trace.transformedDocumentHash),
        hashData: hex(trace.hashData),
        m: hex(trace.m),
        auxRand: hex(auxRand),
        proofBytes: hex(trace.proofBytes),
        proofValue: proof.proofValue,
      }));
      await addCase(name, c.purpose, securedDocument, { create: {
        document: `documents/${document}.json`,
        options: `${dir}/options.json`,
        transformedDocument: `${dir}/transformedDocument.txt`,
        canonicalProofConfig: `${dir}/canonicalProofConfig.txt`,
        trace: `${dir}/trace.json`,
        key,
        auxRand: hex(auxRand),
      } });
    };

    // ---- Single proofs.
    await create('even-key', {
      aux: 0x00,
      purpose: 'The base case. The public key has an even Y coordinate, and aux_rand is 32 bytes of 00.',
    });
    await create('odd-key', {
      key: 'key2', aux: 0xff,
      purpose: 'The public key has an odd Y coordinate, and aux_rand is 32 bytes of FF.',
    });
    await create('no-created', {
      options: { created: undefined },
      purpose: 'The proof options have no created member.',
    });
    await create('non-ascii', {
      document: 'credential-non-ascii', key: 'key2',
      purpose: 'The document has text that is not ASCII. The hash input is the UTF-8 encoding of the canonical text, with no Unicode normalization.',
    });
    await create('parity-byte', {
      key: 'key2', options: { verificationMethod: withFirstByte(keys.key2, 0x02) },
      purpose: 'The public key data of key2 starts with 03, but the verification method gives it with 02. The Verification Function uses only the last 32 bytes, so the proof verifies. Three key pairs of the v0.1.0 vectors have the same mismatch.',
    });
    await create('minimal', {
      document: 'credential-minimal',
      purpose: 'A document with one context.',
    });
  }

  out('manifest.json', jsonFile({
    set: SET_NAME,
    description: 'Test vectors of the cryptosuites bip340-rdfc-2025 and bip340-jcs-2025.',
    keys: 'keys.json',
    cases,
  }));
  return { files, checks, cases };
}
