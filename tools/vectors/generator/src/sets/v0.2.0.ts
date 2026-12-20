/**
 * The vector set `v0.2.0`: the test vectors that this generator defines for `bip340-rdfc-2025` and
 * `bip340-jcs-2025`.
 *
 * Each byte of the set comes from the definitions in this module: the documents, the secret keys, the proof
 * options, and the `aux_rand` of each signature. The module reads no file of `TestVectors/`.
 *
 * The module states the expected result of each case, and it runs Verify Proof on each case. A result that
 * differs from the stated result is a failed check, and `generate.ts` then writes no file.
 */
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad } from '@scure/base';
import canonicalize from 'canonicalize';
import type { DocumentLoader } from '../contexts.ts';
import { type SetFile, jsonFile } from '../fileset.ts';
import { type KeyPair, didKeyVerificationMethod, keyPairFromSecret, multibaseDecode, multibaseEncode, retrievePublicKeyBytes } from '../keys.ts';
import { addProof, verifyProofs } from '../proof-sets.ts';
import { type Trace, type VerifyResult, bip340Signer, CONTEXT_CHECK, createProof } from '../suite.ts';
import { type Bytes, type Json, clone, concat, hex, utf8 } from '../util.ts';
import type { Check } from './v0.1.0.ts';

export const SET_NAME = 'v0.2.0';

const TYPE = 'DataIntegrityProof';
const PURPOSE = 'assertionMethod';
const RDFC = 'bip340-rdfc-2025';
const JCS = 'bip340-jcs-2025';
const SUITES = [{ suite: RDFC, tag: 'rdfc', other: JCS }, { suite: JCS, tag: 'jcs', other: RDFC }];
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
  // A document with no `@context` member. Only `bip340-jcs-2025` can sign it.
  'credential-no-context': CREDENTIAL_NO_CONTEXT,
};

/** The step of Verify Proof that gives `verified` false. */
type Failure = 'decode' | 'context' | 'bip340';
const STEP: Record<Failure, string> = {
  decode: 'Verify Proof, step 4: the proofValue is not a base58-btc Multibase value',
  context: 'Verify Proof, step 5: the @context of the document does not start with the values of the @context of the proof',
  bip340: 'Verification Function, step 3: BIP340 Verify gives false',
};

type Expect = {
  verified: boolean;
  /** For `verified` false: the step that fails, and the cause in words. */
  failure?: Failure;
  cause?: string;
  /** For a document with more than one proof: the result of each proof. */
  proofs?: boolean[];
  /** The result of the Verify Proof algorithm of the `v0.1.0` text, if it is not `verified`. */
  earlier?: boolean;
};

export type BuiltV020 = { files: SetFile[]; checks: Check[]; cases: Json[]; signatures: number };

const reversed = (o: Json): Json => Object.fromEntries(Object.entries(o).reverse());
const asList = (v: Json): Json[] => v === undefined ? [] : Array.isArray(v) ? v : [v];

function classify(r: VerifyResult): string {
  if(r.verified) return 'verified';
  if(r.error === undefined && r.trace.m !== undefined) return 'bip340';
  if(r.error !== undefined && r.error.includes('base58-btc Multibase')) return 'decode';
  if(r.error === CONTEXT_CHECK) return 'context';
  return `other (${r.error})`;
}

/**
 * Verify Proof (bip340-jcs-2025) of the specification text at `v0.1.0`, for a document with one proof. That
 * text makes the proof configuration from the proof as received, and it reads the `@context` member of the
 * proof. The set uses this function only to mark the cases where the 2 texts give different results.
 */
function verifyEarlierJcs(securedDocument: Json): boolean {
  try {
    const unsecuredDocument = clone(securedDocument);
    delete unsecuredDocument.proof;
    const proofOptions = clone(securedDocument.proof);
    delete proofOptions.proofValue;
    const proofBytes = multibaseDecode(securedDocument.proof.proofValue);
    if(proofOptions['@context'] !== undefined) {
      const ofDocument = asList(securedDocument['@context']);
      const ofProof = asList(proofOptions['@context']);
      if(!ofProof.every((v, i) => JSON.stringify(v) === JSON.stringify(ofDocument[i]))) return false;
      unsecuredDocument['@context'] = proofOptions['@context'];
    }
    if(proofOptions.type !== TYPE || proofOptions.cryptosuite !== JCS) return false;
    const hashData = concat(sha256(utf8(canonicalize(proofOptions) as string)), sha256(utf8(canonicalize(unsecuredDocument) as string)));
    return schnorr.verify(proofBytes, sha256(hashData), retrievePublicKeyBytes(proofOptions.verificationMethod).slice(-32));
  } catch {
    return false;
  }
}

export async function buildV020(documentLoader: DocumentLoader): Promise<BuiltV020> {
  const files: SetFile[] = [];
  const checks: Check[] = [];
  const cases: Json[] = [];
  const secured = new Map<string, Json>();
  let signatures = 0;
  const out = (path: string, bytes: Bytes) => { files.push({ path, bytes, cls: 'generated' }); };
  const check = (ok: boolean, id: string, detail: string) => { checks.push({ ok, id, detail }); };

  // ---- Keys and documents.
  const keys: Record<string, KeyPair> = {};
  const keyFile: Json = {};
  for(const [name, def] of Object.entries(KEYS)) {
    const k = keyPairFromSecret(def.secretKeyMultibase);
    keys[name] = k;
    check(k.evenY === def.evenY, `K-PARITY:${name}`, `the computed public key ${hex(k.publicKey)} has an ${k.evenY ? 'even' : 'odd'} Y coordinate`);
    keyFile[name] = {
      secretKeyMultibase: k.secretKeyMultibase,
      publicKeyMultibase: k.publicKeyMultibase,
      verificationMethod: k.verificationMethod,
      secretKey: hex(k.secretKey),
      publicKey: hex(k.publicKey),
      evenY: k.evenY,
    };
  }
  out('keys.json', jsonFile({ note: 'Test keys. Each secret key is public. Do not use these keys for another purpose.', keys: keyFile }));
  for(const [name, value] of Object.entries(DOCUMENTS)) out(`documents/${name}.json`, jsonFile(value));

  /** The stated `aux_rand` of a signature: 32 equal bytes, or SHA-256 of a text that names the case. */
  const auxOf = (id: string, fill?: number): Bytes => {
    signatures++;
    return fill === undefined ? sha256(utf8(`aux_rand of ${SET_NAME}/${id}`)) : new Uint8Array(32).fill(fill);
  };

  /** The proof options of a case. The member order is the order of the `v0.1.0` vectors. */
  const optionsOf = (suite: string, verificationMethod: string, o: { created?: string | null; context?: Json; more?: Json } = {}): Json => {
    const options: Json = { type: TYPE, ...(o.more?.id ? { id: o.more.id } : {}), cryptosuite: suite };
    if(o.created !== null) options.created = o.created ?? CREATED;
    options.verificationMethod = verificationMethod;
    options.proofPurpose = PURPOSE;
    if(o.more?.previousProof !== undefined) options.previousProof = o.more.previousProof;
    if(o.context !== undefined) options['@context'] = clone(o.context);
    return options;
  };

  /** Add the manifest entry of a case, and check the stated result against Verify Proof of this generator. */
  const addCase = async (entry: Json, document: Json, expect: Expect) => {
    const id: string = entry.id;
    check(!secured.has(id), `C-ID:${id}`, 'the case id is the id of no other case');
    secured.set(id, document);
    const all = await verifyProofs(document, documentLoader);
    const got = all.results.map(r => r.verified);
    check(all.verified === expect.verified, `V-RESULT:${id}`, `Verify Proof gives ${all.verified}, the case states ${expect.verified}`);
    if(expect.proofs) check(JSON.stringify(got) === JSON.stringify(expect.proofs), `V-PROOFS:${id}`, `the proofs give ${got.join(', ')}, the case states ${expect.proofs.join(', ')}`);
    else check(got.length === 1, `V-ONE-PROOF:${id}`, `the document has ${got.length} proof`);
    if(!expect.verified) {
      const steps = [...new Set(all.results.filter(r => !r.verified).map(classify))];
      check(steps.length === 1 && steps[0] === expect.failure, `V-STEP:${id}`, `the step that fails: ${steps.join(', ')}; the case states ${expect.failure}`);
    }
    const one = !Array.isArray(document.proof);
    if(entry.cryptosuite === JCS && one) {
      const earlier = verifyEarlierJcs(document);
      check(earlier === (expect.earlier ?? expect.verified), `V-EARLIER:${id}`, `Verify Proof of the v0.1.0 text gives ${earlier}, the case states ${expect.earlier ?? expect.verified}`);
    }
    cases.push({
      ...entry,
      verified: expect.verified,
      ...(expect.proofs ? { proofs: expect.proofs } : {}),
      ...(expect.earlier !== undefined ? { verifiedEarlierText: expect.earlier } : {}),
      ...(expect.verified ? {} : { error: { step: STEP[expect.failure as Failure], cause: expect.cause } }),
    });
  };

  /** Write the values of one Create Proof run. A `.txt` file holds exactly the bytes of the hash input. */
  const writeRun = (dir: string, options: Json, trace: Trace, auxRand: Bytes, proofValue: string): Json => {
    out(`${dir}/options.json`, jsonFile(options));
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
      proofValue,
    }));
    return {
      options: `${dir}/options.json`,
      transformedDocument: `${dir}/transformedDocument.txt`,
      canonicalProofConfig: `${dir}/canonicalProofConfig.txt`,
      trace: `${dir}/trace.json`,
    };
  };

  /** A case that Create Proof makes: one proof on a document of `documents/`. */
  const createCase = async (c: { id: string; suite: string; purpose: string; document: string; options: Json; key: string; auxFill?: number; expect?: Expect }) => {
    const dir = `cases/${c.id}`;
    const auxRand = auxOf(c.id, c.auxFill);
    const signer = bip340Signer(new Map([[c.options.verificationMethod, keys[c.key].secretKey]]), auxRand);
    const { proof, trace } = await createProof(DOCUMENTS[c.document], c.options, signer, documentLoader);
    const document = { ...clone(DOCUMENTS[c.document]), proof };
    const run = writeRun(dir, c.options, trace, auxRand, proof.proofValue);
    out(`${dir}/secured.json`, jsonFile(document));
    await addCase({
      id: c.id, cryptosuite: c.suite, purpose: c.purpose, secured: `${dir}/secured.json`,
      create: { document: `documents/${c.document}.json`, ...run, key: c.key, auxRand: hex(auxRand) },
    }, document, c.expect ?? { verified: true });
  };

  /** A case that changes the secured document of another case. Only Verify Proof applies to it. */
  const derivedCase = async (c: { id: string; suite: string; purpose: string; from: string; change: string; edit: (document: Json) => Json | void; expect: Expect }) => {
    const base = secured.get(c.from);
    if(!base) throw new Error(`the case ${c.id} names no earlier case: ${c.from}`);
    const copy = clone(base);
    const document = c.edit(copy) ?? copy;
    check(JSON.stringify(document) !== JSON.stringify(base), `D-CHANGED:${c.id}`, `the document differs from the document of ${c.from}`);
    out(`cases/${c.id}/secured.json`, jsonFile(document));
    await addCase({ id: c.id, cryptosuite: c.suite, purpose: c.purpose, secured: `cases/${c.id}/secured.json`, derivedFrom: c.from, change: c.change }, document, c.expect);
  };
  const signatureCase = (change: string, f: (sig: Bytes) => string): { change: string; edit: (d: Json) => void } => ({
    change,
    edit: d => { d.proof.proofValue = f(multibaseDecode(d.proof.proofValue)); },
  });

  for(const { suite, tag, other } of SUITES) {
    const jcs = suite === JCS;
    const vm = (name: string) => keys[name].verificationMethod;
    const id = (name: string) => `${tag}-${name}`;

    // ---- Single proofs.
    await createCase({ id: id('even-key'), suite, document: 'credential', key: 'key1', auxFill: 0x00, options: optionsOf(suite, vm('key1')),
      purpose: 'The base case. The public key has an even Y coordinate. The aux_rand is 32 bytes 00.' });
    await createCase({ id: id('odd-key'), suite, document: 'credential', key: 'key2', auxFill: 0xff, options: optionsOf(suite, vm('key2')),
      purpose: 'The public key has an odd Y coordinate. The aux_rand is 32 bytes FF.' });
    await createCase({ id: id('no-created'), suite, document: 'credential', key: 'key1', options: optionsOf(suite, vm('key1'), { created: null }),
      purpose: 'The proof options have no created member.' });
    await createCase({ id: id('non-ascii'), suite, document: 'credential-non-ascii', key: 'key2', options: optionsOf(suite, vm('key2')),
      purpose: 'The document has text that is not ASCII. The hash input is the UTF-8 encoding of the canonical text, and no step normalizes the text.' });
    const otherParity = didKeyVerificationMethod(multibaseEncode(concat(Uint8Array.of(0xe7, 0x01, 0x02), keys.key2.publicKey.slice(1))));
    check(otherParity !== vm('key2') && hex(retrievePublicKeyBytes(otherParity).slice(1)) === hex(keys.key2.publicKey.slice(1)), `K-OTHER-PARITY:${tag}`, 'the verification method has the X coordinate of key2 and the first byte 02');
    await createCase({ id: id('parity-byte'), suite, document: 'credential', key: 'key2', options: optionsOf(suite, otherParity),
      purpose: 'The verification method gives the public key of key2 with the first byte 02, but the Y coordinate is odd (03). 3 key pairs of the v0.1.0 vectors have this form. The Verification Function uses only the last 32 bytes of the key data, so the proof verifies.' });
    await createCase({ id: id('minimal'), suite, document: 'credential-minimal', key: 'key1', options: optionsOf(suite, vm('key1')),
      purpose: 'A document with one context. The cases that add a context after the signing start from this case.' });

    // ---- The `@context` member of the proof options, of the proof, and of the document.
    await createCase({ id: id('options-with-context'), suite, document: 'credential', key: 'key1', options: optionsOf(suite, vm('key1'), { context: [V2, EXAMPLES] }),
      purpose: 'The proof options have an @context member that is equal to the @context of the document. The proof keeps the member. The proof configuration takes @context from the document.' });
    if(jcs) {
      await createCase({ id: id('no-context'), suite, document: 'credential-no-context', key: 'key1', options: optionsOf(suite, vm('key1')),
        purpose: 'The document has no @context member, and the proof options have none. The proof and the proof configuration have no @context member.' });
      await createCase({ id: id('no-context-options-with-context'), suite, document: 'credential-no-context', key: 'key1', options: optionsOf(suite, vm('key1'), { context: [V2, EXAMPLES] }),
        purpose: 'The document has no @context member, but the proof options have one. The proof and the proof configuration keep the member, so Create Proof signs it. Verify Proof gives false, because the document has no @context member.',
        expect: { verified: false, failure: 'context', cause: 'The proof has an @context member, and the document has none.' } });
      await derivedCase({ id: id('proof-context-removed'), suite, from: id('even-key'), change: 'The proof has no @context member.',
        edit: d => { delete d.proof['@context']; },
        purpose: 'The @context member of the proof is removed after the signing, and the document does not change. Verify Proof has no @context of the proof to compare. The proof configuration takes @context from the document, so the signed bytes are the same, and the proof verifies.',
        expect: { verified: true, earlier: false } });
    }
    const withContext = jcs ? id('even-key') : id('options-with-context');
    await derivedCase({ id: id('proof-context-order'), suite, from: withContext, change: 'The values of proof.@context are in the opposite order.',
      edit: d => { d.proof['@context'] = [...d.proof['@context']].reverse(); },
      purpose: jcs
        ? 'The order of the @context values of the proof changes after the signing, and the document does not change. The @context of the document does not start with the values of the proof in the same order.'
        : 'The @context member of the proof changes after the signing, and the document does not change. Verify Proof does not read that member.',
      expect: jcs ? { verified: false, failure: 'context', cause: 'The @context of the proof is not the signed value.' } : { verified: true } });
    if(jcs) {
      await derivedCase({ id: id('proof-context-extended'), suite, from: id('minimal'), change: 'proof.@context has one more value at the end.',
        edit: d => { d.proof['@context'] = [...d.proof['@context'], EXAMPLES]; },
        purpose: 'The @context member of the proof gets one more value after the signing, and the document does not change. The @context of the document has one value, so it does not start with the 2 values of the proof.',
        expect: { verified: false, failure: 'context', cause: 'The @context of the proof is not the signed value.' } });
    }
    await derivedCase({ id: id('document-context-extended'), suite, from: id('minimal'), change: 'The @context of the document has one more value at the end.',
      edit: d => { d['@context'] = [...d['@context'], EXAMPLES]; },
      purpose: jcs
        ? 'The @context of the document gets one more value after the signing. The @context of the document starts with the value of the proof, so Verify Proof uses the @context of the proof for the document. The signed bytes are the same, and the proof verifies. The verified document has the @context of the proof.'
        : 'The @context of the document gets one more value after the signing. The new context changes no term of the document, so the RDF dataset of the document and of the proof configuration is the same, and the proof verifies.',
      expect: { verified: true } });
    await derivedCase({ id: id('document-context-order'), suite, from: id('even-key'), change: 'The values of the @context of the document are in the opposite order.',
      edit: d => { d['@context'] = [...d['@context']].reverse(); },
      purpose: jcs
        ? 'The order of the @context values of the document changes after the signing. The @context of the document does not start with the values of the proof in the same order.'
        : 'The order of the @context values of the document changes after the signing. For these 2 contexts the order changes no term, so the RDF dataset is the same, and the proof verifies.',
      expect: jcs ? { verified: false, failure: 'context', cause: 'The @context of the document is not the signed value.' } : { verified: true } });
    await derivedCase({ id: id('member-order'), suite, from: id('even-key'), change: 'The members of the document and the members of the proof are in the opposite order.',
      edit: d => { const { proof, ...rest } = d; return { proof: reversed(proof), ...reversed(rest) }; },
      purpose: 'The member order of the JSON text changes after the signing. The canonical forms do not change, so the proof verifies.',
      expect: { verified: true } });

    // ---- Each cause of `verified` false.
    const no = (cause: string, failure: Failure = 'bip340'): Expect => ({ verified: false, failure, cause });
    await derivedCase({ id: id('document-changed'), suite, from: id('even-key'), change: 'credentialSubject.alumniOf has another value.',
      edit: d => { d.credentialSubject.alumniOf = 'Another School'; },
      purpose: 'A value of the document changes after the signing.', expect: no('The document is not the signed document.') });
    await derivedCase({ id: id('proof-option-changed'), suite, from: id('even-key'), change: 'proof.created is one second later.',
      edit: d => { d.proof.created = '2025-01-01T00:00:01Z'; },
      purpose: 'A proof option changes after the signing.', expect: no('The proof configuration is not the signed proof configuration.') });
    await derivedCase({ id: id('verification-method-changed'), suite, from: id('even-key'), change: 'proof.verificationMethod names key3.',
      edit: d => { d.proof.verificationMethod = vm('key3'); },
      purpose: 'The verification method of the proof changes to another key after the signing.', expect: no('The proof configuration is not the signed proof configuration, and the public key is not the key of the signer.') });
    await createCase({ id: id('wrong-secret-key'), suite, document: 'credential', key: 'key3', options: optionsOf(suite, vm('key1')),
      purpose: 'The signature is a signature of the secret key of key3, but the verification method names key1. The document and the proof configuration are the signed values.',
      expect: no('The public key of the verification method is not the key of the signer.') });
    await derivedCase({ id: id('cryptosuite-changed'), suite, from: id('even-key'), change: `proof.cryptosuite is ${other}.`,
      edit: d => { d.proof.cryptosuite = other; },
      purpose: 'The cryptosuite of the proof changes to the other cryptosuite after the signing.', expect: no('The proof configuration and the canonical forms are not the signed values.') });
    await derivedCase({ id: id('signature-changed'), suite, from: id('even-key'), ...signatureCase('The last bit of the signature is the opposite bit.', sig => multibaseEncode(Uint8Array.of(...sig.slice(0, 63), sig[63] ^ 1))),
      purpose: 'One bit of the signature changes.', expect: no('The signature is not the signature of the message.') });
    await derivedCase({ id: id('signature-63-bytes'), suite, from: id('even-key'), ...signatureCase('proofValue encodes the first 63 bytes of the signature.', sig => multibaseEncode(sig.slice(0, 63))),
      purpose: 'The proof bytes are too short.', expect: no('The proof bytes have 63 bytes. A BIP340 signature has 64 bytes.') });
    await derivedCase({ id: id('signature-65-bytes'), suite, from: id('even-key'), ...signatureCase('proofValue encodes the signature and one more byte 00.', sig => multibaseEncode(concat(sig, Uint8Array.of(0)))),
      purpose: 'The proof bytes are too long.', expect: no('The proof bytes have 65 bytes. A BIP340 signature has 64 bytes.') });
    await derivedCase({ id: id('proof-value-base64url'), suite, from: id('even-key'), ...signatureCase('proofValue is the base64url-no-pad Multibase text (header u) of the same 64 bytes.', sig => 'u' + base64urlnopad.encode(sig)),
      purpose: 'The proofValue has a Multibase encoding that is not base58-btc.', expect: no('The proofValue has the Multibase header u. The header of base58-btc is z.', 'decode') });

    // ---- A proof set (P1, P2) and a proof chain (P3 after P1 and P2; P4 after P3). Each signature has a stated aux_rand.
    const P1 = 'urn:uuid:11111111-1111-4111-8111-111111111111';
    const P2 = 'urn:uuid:22222222-2222-4222-8222-222222222222';
    const P3 = 'urn:uuid:33333333-3333-4333-8333-333333333333';
    const steps: { name: string; key: string; options: Json; purpose: string }[] = [
      { name: 'proof-set-1', key: 'key1', options: optionsOf(suite, vm('key1'), { more: { id: P1 } }),
        purpose: 'The first proof of a proof set: P1 of key1. The proof member is one object.' },
      { name: 'proof-set-2', key: 'key2', options: optionsOf(suite, vm('key2'), { more: { id: P2 } }),
        purpose: 'A proof set: P1 and P2 of key2. Each proof signs the document with no proof.' },
      { name: 'proof-chain-1', key: 'key3', options: optionsOf(suite, vm('key3'), { created: '2025-01-02T00:00:00Z', more: { id: P3, previousProof: [P1, P2] } }),
        purpose: 'A proof chain: P3 of key3 with previousProof as a list of 2 ids. P3 signs the document with P1 and P2.' },
      { name: 'proof-chain-2', key: 'key4', options: optionsOf(suite, vm('key4'), { created: '2025-01-03T00:00:00Z', more: { previousProof: P3 } }),
        purpose: 'A longer proof chain: P4 of key4 with no id and with previousProof as one string. P4 signs the document with only P3.' },
    ];
    let current: Json = DOCUMENTS.credential;
    for(const [index, s] of steps.entries()) {
      const dir = `cases/${id(s.name)}`;
      const auxRand = auxOf(id(s.name));
      const signer = bip340Signer(new Map([[s.options.verificationMethod, keys[s.key].secretKey]]), auxRand);
      const r = await addProof(current, s.options, signer, documentLoader);
      const run = writeRun(dir, s.options, r.trace, auxRand, r.proof.proofValue);
      // The input document of a proof with `previousProof` holds the proofs that it names.
      const chained = r.inputDocument.proof !== undefined;
      if(chained) out(`${dir}/inputDocument.json`, jsonFile(r.inputDocument));
      out(`${dir}/secured.json`, jsonFile(r.securedDocument));
      await addCase({
        id: id(s.name), cryptosuite: suite, purpose: s.purpose, secured: `${dir}/secured.json`,
        create: { document: chained ? `${dir}/inputDocument.json` : 'documents/credential.json', ...run, key: s.key, auxRand: hex(auxRand), ...(index > 0 ? { addedTo: id(steps[index - 1].name) } : {}) },
      }, r.securedDocument, index === 0 ? { verified: true } : { verified: true, proofs: Array(index + 1).fill(true) });
      current = r.securedDocument;
    }
    await derivedCase({ id: id('proof-chain-previous-changed'), suite, from: id('proof-chain-2'), change: 'The created member of P2 is one second later.',
      edit: d => { d.proof[1].created = '2025-01-01T00:00:01Z'; },
      purpose: 'A proof that a later proof names in previousProof changes. P2 does not verify. P3 does not verify, because P3 signs the document with P1 and P2. P1 and P4 verify.',
      expect: { verified: false, proofs: [true, false, false, true], failure: 'bip340', cause: 'P2 is not the signed proof, and the input document of P3 holds P2.' } });
  }

  const count = (v: boolean) => cases.filter(c => c.verified === v).length;
  out('manifest.json', jsonFile({
    set: SET_NAME,
    description: 'Test vectors of the cryptosuites bip340-rdfc-2025 and bip340-jcs-2025. See README.md for the members of a case.',
    keys: 'keys.json',
    cases,
  }));
  out('README.md', utf8(readme(cases.length, count(true), count(false), signatures, files.length + 1)));
  return { files, checks, cases, signatures };
}

const readme = (total: number, positive: number, negative: number, signatures: number, fileCount: number): string => `# Test vectors, set \`${SET_NAME}\`

This folder holds test vectors of the cryptosuites \`bip340-rdfc-2025\` and \`bip340-jcs-2025\`. The vector generator in \`tools/vectors/generator/\` makes each file of this folder, this file too. Do not edit a file here. Change \`src/sets/${SET_NAME}.ts\` of the generator, and run the generator again.

The set has ${total} cases: ${positive} with the result \`verified\` true, and ${negative} with the result \`verified\` false. It has ${signatures} signatures and ${fileCount} files.

## Make the set again

\`\`\`
cd tools/vectors/generator
bun install --frozen-lockfile
bun src/generate.ts --check
\`\`\`

\`--check\` builds the set and compares each file with this folder, byte for byte. With no option, \`src/generate.ts\` writes the set to this folder. The generator makes no network request: the JSON-LD contexts come from \`tools/vectors/contexts/\`.

## Files

| File | Content |
|------|---------|
| \`manifest.json\` | One entry for each case |
| \`keys.json\` | The 4 key pairs. These are test keys, and each secret key is public |
| \`documents/\` | The documents with no proof |
| \`cases/<id>/secured.json\` | The secured document of the case: the input of Verify Proof |
| \`cases/<id>/options.json\` | The proof options: an input of Create Proof |
| \`cases/<id>/inputDocument.json\` | For a proof with \`previousProof\`: the document that the proof signs |
| \`cases/<id>/transformedDocument.txt\` | The canonical document |
| \`cases/<id>/canonicalProofConfig.txt\` | The canonical proof configuration |
| \`cases/<id>/trace.json\` | The other values of the Create Proof run |

A JSON file has an indent of 2 spaces and a line feed at the end. All files are UTF-8, and some have text that is not ASCII. A \`.txt\` file holds exactly the bytes of the hash input, and the generator adds no line feed to it. Thus the RDFC-1.0 text ends with a line feed, and the JCS text does not.

Each public key of \`keys.json\` is computed from its secret key. \`key1\` and \`key3\` have an even Y coordinate, and \`key2\` and \`key4\` have an odd Y coordinate.

## Members of a case in \`manifest.json\`

| Member | Meaning |
|--------|---------|
| \`id\` | The name of the case, and of its folder in \`cases/\` |
| \`cryptosuite\` | The cryptosuite of the case |
| \`purpose\` | What the case shows |
| \`secured\` | The file with the secured document |
| \`verified\` | The result that Verify Proof must give for \`secured\`. For a document with more than one proof, \`verified\` is true only if each proof verifies |
| \`proofs\` | For a document with more than one proof: the result of each proof, in the order of the \`proof\` list |
| \`create\` | For a case that Create Proof makes: the inputs and the values of the run (see below) |
| \`derivedFrom\`, \`change\` | For a case that changes the secured document of another case: the id of that case, and the change |
| \`error\` | For \`verified\` false: the step of Verify Proof that fails (\`step\`), and the cause (\`cause\`) |
| \`verifiedEarlierText\` | See "Results of the earlier text" |

Members of \`create\`:

| Member | Meaning |
|--------|---------|
| \`document\` | The file with the document that the proof signs |
| \`options\` | The file with the proof options |
| \`key\` | The key pair of \`keys.json\` whose secret key signs |
| \`auxRand\` | The auxiliary random data \`a\` of BIP340 Sign (32 bytes, hexadecimal) |
| \`transformedDocument\`, \`canonicalProofConfig\` | The files with the 2 canonical texts |
| \`trace\` | The file with the other values of the run |
| \`addedTo\` | For a proof of a set or a chain: the case whose secured document gets this proof |

Create Proof with \`document\`, \`options\`, the secret key of \`key\`, and \`auxRand\` gives the proof of \`secured\`, byte for byte. An implementation that cannot set the auxiliary random data cannot make the same signature. Its signature is valid if it verifies.

Members of \`trace.json\`, with the names of the specification:

| Member | Meaning |
|--------|---------|
| \`proofConfig\` | The proof configuration |
| \`proofConfigHash\` | SHA-256 of the canonical proof configuration (32 bytes) |
| \`transformedDocumentHash\` | SHA-256 of the canonical document (32 bytes) |
| \`hashData\` | \`proofConfigHash\` and then \`transformedDocumentHash\` (64 bytes) |
| \`m\` | The BIP340 message: SHA-256 of \`hashData\` (32 bytes) |
| \`auxRand\` | The auxiliary random data of BIP340 Sign (32 bytes) |
| \`proofBytes\` | The signature (64 bytes) |
| \`proofValue\` | The base58-btc Multibase text of \`proofBytes\` |

Each byte value is lowercase hexadecimal text.

## Cases with the result \`verified\` false

A verifier must not give \`verified\` true for such a case. The member \`error.step\` names the step that fails in the generator. The specification does not give an error type for each failure, so the manifest gives none.

## Results of the earlier text

For each \`bip340-jcs-2025\` case with one proof, the generator also runs the Verify Proof algorithm of the specification text at \`v0.1.0\`. That algorithm makes the proof configuration from the proof as received, so a proof with no \`@context\` member gives another hash input. If its result is not the value of \`verified\`, the case has the member \`verifiedEarlierText\` with that result. A verifier that implements the earlier text gives that result.
`;
