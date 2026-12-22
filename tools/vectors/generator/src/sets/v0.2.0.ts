/**
 * The vector set `v0.2.0`: the test vectors that this generator defines for `bip340-rdfc-2025` and
 * `bip340-jcs-2025`.
 *
 * Build the set in memory from the definitions below. Derive the public keys from the test secret keys
 * and build the unsigned documents without reading `TestVectors/`.
 *
 * The set has the keys and the documents. It has no case yet.
 */
import type { DocumentLoader } from '../contexts.ts';
import { type SetFile, jsonFile } from '../fileset.ts';
import { type KeyPair, keyPairFromSecret } from '../keys.ts';
import { type Bytes, type Json, hex } from '../util.ts';
import type { Check } from './v0.1.0.ts';

export const SET_NAME = 'v0.2.0';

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
  // The document of the `v0.1.0` vectors.
  'credential': CREDENTIAL,
  // Text that is not ASCII: characters of 2, 3, and 4 bytes in UTF-8, and the letter e with a combining
  // accent (2 code points) next to the one code point of the same letter. No step normalizes the text.
  'credential-non-ascii': {
    ...CREDENTIAL,
    name: 'Dipl\u00f4me d\u2019ancien \u00e9l\u00e8ve',
    description: 'Za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144. \u5352\u696d\u8a3c\u660e\u66f8 \u{1f393}. e\u0301 and \u00e9 are different text.',
    credentialSubject: { id: 'did:example:abcdefgh', alumniOf: 'H\u00f8gskolen i \u00d8stfold' },
  },
  // A document with only the first context. The cases that add a context to a signed document start here.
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

export type BuiltV020 = { files: SetFile[]; checks: Check[]; cases: Json[]; signatures: number };

export async function buildV020(documentLoader: DocumentLoader): Promise<BuiltV020> {
  const files: SetFile[] = [];
  const checks: Check[] = [];
  const cases: Json[] = [];
  const signatures = 0;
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

  out('manifest.json', jsonFile({
    set: SET_NAME,
    description: 'Test vectors of the cryptosuites bip340-rdfc-2025 and bip340-jcs-2025.'
      + (cases.length ? ' See README.md for the members of a case.' : ''),
    keys: 'keys.json',
    cases,
  }));
  return { files, checks, cases, signatures };
}
