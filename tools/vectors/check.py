#!/usr/bin/env python3
"""Offline verifier for the files in TestVectors/.

The verifier shares no code with the vector generator. It uses libsecp256k1
(coincurve), BIP340 reference.py, PyLD (URDNA2015), rfc8785 and base58.

Groups:
  K    key pairs
  S    single proofs (bip340-rdfc-2025, bip340-jcs-2025)
  P    proof sets and proof chains (VC Data Integrity 1.0 sections 4.3 and 4.5)
  F    file coverage and TestVectors/README.md
  N    negative vectors (TestVectors/negative/manifest.json, if present);
       each of the 2 BIP340 verifiers must give the expected result
  PIN  deployed bytes of the 2025 cryptosuites (the file content at commit 1202bcc)
  CTX, REF  pinned JSON-LD contexts and the vendored reference.py
A PIN, CTX or REF assertion can never be a known failure.

Each assertion has a stable ID and gets one log line: PASS, FAIL, XFAIL or
XPASS. An assertion in the known-failures file gives XFAIL if it fails with
the recorded "observed" value. A FAIL or an XPASS gives exit code 1.

Run: python -I -B tools/vectors/check.py --root . --known-failures tools/vectors/known-failures.json
"""
from __future__ import annotations

import socket


def _no_network(*args, **kwargs):
    raise OSError('check.py: network access is disabled')


# The guard goes before the other imports, so that no library can open a connection.
socket.socket.connect = _no_network
socket.socket.connect_ex = _no_network
socket.getaddrinfo = _no_network
socket.create_connection = _no_network

import argparse  # noqa: E402
import copy  # noqa: E402
import hashlib  # noqa: E402
import importlib.util  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

import base58  # noqa: E402
import rfc8785  # noqa: E402
from coincurve import PrivateKey, PublicKey, PublicKeyXOnly  # noqa: E402
from pyld import jsonld  # noqa: E402

HERE = Path(__file__).resolve().parent
N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HDR_PUB = bytes([0xE7, 0x01])   # multicodec secp256k1-pub (0xe7)
HDR_PRIV = bytes([0x81, 0x26])  # multicodec secp256k1-priv (0x1301)
SUITES = ('bip340-rdfc-2025', 'bip340-jcs-2025')

# bip-0340/ holds reference.py and LICENSE of
# https://github.com/bitcoin/bips/tree/5aadddb511a5dcfe4599531bd8ae5e5b96d0f793/bip-0340, byte for byte.
REFERENCE_SHA256 = '4b1d4ad9e60820df4a6d239733d52b014bc03e4c47afd757a2fe4d3b586d892c'

# Deployed bytes of the 2025 cryptosuites: the content of these files at commit 1202bcc.
# Implementations use these values, so a change to one of them needs a new cryptosuite identifier.
PIN_FILES = {
    'bip340-jcs-2025/finalHashJCS.txt': '4867b3e5fe6432a2ce023dff3dad5ed6dd95e1ea6a6bb50691df50b0de419f76',
    'bip340-rdfc-2025/finalHashDataInt.txt': '02418bcf1802efb7344cfe1797038723837be8acf194103b0eb280385e3de09f',
    'bip340-jcs-2025/sigHexJCS.txt':
        'eb0e6f7b62855b1820968f3b918e01503776a98746f011b6e739d3faed1c968c'
        'a8b34b19a9d29d02663952a42677cf267c916014d3e489d62bbb55a94d63258c',
    'bip340-rdfc-2025/sigHexDataInt.txt':
        '0242772115c647162ea28af9017e3c19a9734e639e6c68bc34a2170540e3039b'
        'aaa2a286f8d968cc300ea4019663d70d6d01c5642bae12a3863041d9d1b483b0',
    'bip340-jcs-2025/sigBTC58JCS.txt':
        'z5haDiPax5gaSEBrzkkkyDXharKNHSGh6LJxPZJ5i3o67euzS6VXkCHPLP8mz6qXP53kXP7q3DxDfery5CRTb5duu',
    'bip340-rdfc-2025/sigBTC58DataInt.txt':
        'z3cyd8Y646CvZGdMqTxqvvCn7DxtUUbPXzVi63BUNq4yzig9EEV9Z6i43J2Dskh4VMRwGmxXLSZfdSd168AtL6c7',
}
PIN_PROOF_VALUES = {
    'bip340-jcs-2025/signedJCS.json': PIN_FILES['bip340-jcs-2025/sigBTC58JCS.txt'],
    'bip340-rdfc-2025/signedDataInt.json': PIN_FILES['bip340-rdfc-2025/sigBTC58DataInt.txt'],
}
# Only the value of publicKeyMultibase is pinned. The other member of keyPair.json has the
# wrong name, privateKeyMultibase (a known failure), and the correction of that name changes it.
PIN_PUBLIC_KEY = {'keyPair.json': 'zQ3shcJDnkBjY3XqD4WVKktWQZqgQSrYzhaTo6gxcs6GXjUuM'}

SINGLE = {
    'bip340-rdfc-2025': {
        'canon': 'canonDocDataInt.txt', 'docHash': 'docHashDataInt.txt', 'proofConfig': 'proofConfigDataInt.json',
        'proofCanon': 'proofCanonDataInt.txt', 'proofHash': 'proofHashDataInt.txt',
        'combined': 'combinedHashDataInt.txt', 'final': 'finalHashDataInt.txt', 'aux': 'randomAuxHexDataInt.txt',
        'sigHex': 'sigHexDataInt.txt', 'sigB58': 'sigBTC58DataInt.txt', 'signed': 'signedDataInt.json',
    },
    'bip340-jcs-2025': {
        'canon': 'canonDocJCS.txt', 'docHash': 'docHashJCS.txt', 'proofConfig': 'proofConfigJCS.json',
        'proofCanon': 'proofCanonJCS.txt', 'proofHash': 'proofHashJCS.txt', 'combined': 'combinedHashJCS.txt',
        'final': 'finalHashJCS.txt', 'hashData': 'hashDataJCS.txt', 'aux': 'randomAuxHexJCS.txt',
        'sigHex': 'sigHexJCS.txt', 'sigB58': 'sigBTC58JCS.txt', 'signed': 'signedJCS.json',
    },
}
# The `created` value of the single-proof examples.
CREATED = '2023-02-24T23:36:38Z'

PSC = 'proof-set-chain/'
# Folders of TestVectors/ that the vector generator (tools/vectors/generator) makes and checks.
# This check does not read them.
GENERATED_SETS = ('v0.2.0/',)
# label, options file, signed options file, key, input secured document, temporary document, output document
STEPS = [
    ('P1', 'proofSetConfig1.json', 'proofSetConfigSigned1.json', 'keyPair1', None, None, 'signedProofSet1.json'),
    ('P2', 'proofSetConfig2.json', 'proofSetConfigSigned2.json', 'keyPair2', 'signedProofSet1.json', None,
     'signedProofSet2.json'),
    ('P3', 'proofChainConfig1.json', 'proofChainConfigSigned1.json', 'keyPair3', 'signedProofSet2.json',
     'proofChainTempDoc1.json', 'signedProofChain1.json'),
    ('P4', 'proofChainConfig2.json', 'proofChainConfigSigned2.json', 'keyPair4', 'signedProofChain1.json',
     'proofChainTempDoc2.json', 'signedProofChain2.json'),
]


class Failure(Exception):
    """An assertion failed. `observed` is the value that the known-failures file can record."""

    def __init__(self, detail, observed=None):
        super().__init__(detail)
        self.observed = observed


def require(ok, detail, observed=None):
    if not ok:
        raise Failure(detail, observed)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def load_reference():
    path = HERE / 'bip-0340' / 'reference.py'
    spec = importlib.util.spec_from_file_location('bip340_reference', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, hashlib.sha256(path.read_bytes()).hexdigest()


REF, REF_DIGEST = load_reference()


# ------------------------------------------------------------------ encodings

def mb_decode(s: str) -> bytes:
    require(isinstance(s, str) and s.startswith('z'), f'multibase header is {str(s)[:1]!r}, expected z')
    raw = base58.b58decode(s[1:].encode('ascii'))
    require(mb_encode(raw) == s, 'not the base58btc encoding of its bytes')  # b58decode ignores white space
    return raw


def mb_encode(b: bytes) -> str:
    return 'z' + base58.b58encode(b).decode('ascii')


def public_key(mb: str) -> bytes:
    """Returns the 33-byte SEC 1 key of a secp256k1 public Multikey. Accepts 0x02 and 0x03."""
    raw = mb_decode(mb)
    require(raw[:2] == HDR_PUB, f'public key header is {raw[:2].hex()}, expected e701')
    body = raw[2:]
    require(len(body) == 33 and body[0] in (2, 3), f'public key body: {len(body)} bytes, first byte {body[:1].hex()}')
    PublicKey(body)
    return body


def secret_key(mb: str) -> bytes:
    raw = mb_decode(mb)
    require(raw[:2] == HDR_PRIV, f'secret key header is {raw[:2].hex()}, expected 8126')
    body = raw[2:]
    require(len(body) == 32 and 0 < int.from_bytes(body, 'big') < N_ORDER, 'secret key is not 32 bytes in 0 < d < n')
    return body


def vm_xonly(vm: str) -> bytes:
    require(isinstance(vm, str) and vm.startswith('did:key:') and '#' in vm, f'verificationMethod {vm!r}')
    did, frag = vm.split('#', 1)
    require(did[len('did:key:'):] == frag, 'did:key fragment differs from the method-specific identifier')
    return public_key(frag)[1:]


# ------------------------------------------------------------------ canonicalization and hashing

def load_contexts(manifest_path: Path):
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    table, digests = {}, {}
    for entry in manifest['contexts']:
        raw = (manifest_path.parent / entry['file']).read_bytes()
        digests[entry['url']] = (hashlib.sha256(raw).hexdigest(), entry['sha256'])
        table[entry['url']] = json.loads(raw)
    return table, digests


CONTEXTS, CONTEXT_DIGESTS = load_contexts(HERE / 'contexts' / 'manifest.json')


def static_loader(url, options=None):
    if url not in CONTEXTS:
        raise RuntimeError(f'context not in tools/vectors/contexts: {url}')
    return {'contentType': 'application/ld+json', 'contextUrl': None, 'documentUrl': url,
            'document': copy.deepcopy(CONTEXTS[url])}


def rdfc(doc) -> bytes:
    """URDNA2015 N-Quads. For printable-ASCII input this equals RDFC-1.0 (group F checks the input)."""
    out = jsonld.normalize(copy.deepcopy(doc), {'algorithm': 'URDNA2015', 'format': 'application/n-quads',
                                                'documentLoader': static_loader})
    return out.encode('utf-8')


def jcs(doc) -> bytes:
    return rfc8785.dumps(doc)


def hashes(canonical_proof_config: bytes, transformed_document: bytes) -> dict:
    """Hashing and the BIP340 message (index.html, both suites).

    hashData = proofConfigHash || transformedDocumentHash (64 bytes): the Hashing algorithm of
    VC Data Integrity 1.1 with the hash name SHA-256.
    m = SHA-256(hashData) (32 bytes): the message of the signature function and the verification function.
    """
    proof_hash = sha256(canonical_proof_config)
    doc_hash = sha256(transformed_document)
    hash_data = proof_hash + doc_hash
    return {'proofHash': proof_hash, 'docHash': doc_hash, 'hashData': hash_data, 'm': sha256(hash_data)}


def verify_libsecp(msg: bytes, xonly: bytes, sig: bytes) -> bool:
    try:
        return bool(PublicKeyXOnly(xonly).verify(sig, msg))
    except Exception:  # noqa: BLE001
        return False


def verify_ref(msg: bytes, xonly: bytes, sig: bytes) -> bool:
    try:
        return bool(REF.schnorr_verify(msg, xonly, sig))
    except Exception:  # noqa: BLE001
        return False


def sign_libsecp(msg: bytes, secret: bytes, aux: bytes) -> bytes:
    return PrivateKey(secret).sign_schnorr(msg, aux)


def proof_hashes(document: dict, proof: dict) -> dict:
    """Transformation, proof configuration and hashing of one proof (both suites)."""
    options = copy.deepcopy(proof)
    options.pop('proofValue', None)
    suite = options.get('cryptosuite')
    require(options.get('type') == 'DataIntegrityProof' and suite in SUITES, f'proof type or cryptosuite: {suite!r}')
    document = copy.deepcopy(document)
    if suite == 'bip340-jcs-2025':
        if '@context' in options:
            doc_ctx = document.get('@context', [])
            p_ctx = options['@context']
            p_list = p_ctx if isinstance(p_ctx, list) else [p_ctx]
            d_list = doc_ctx if isinstance(doc_ctx, list) else [doc_ctx]
            require(d_list[:len(p_list)] == p_list, 'proof @context is not a prefix of the document @context')
            document['@context'] = p_ctx
        return hashes(jcs(options), jcs(document))
    options['@context'] = document.get('@context')
    return hashes(rdfc(options), rdfc(document))


def verify_proof(document: dict, proof: dict) -> dict:
    """Verify Proof for one proof. `document` is the secured document without this proof."""
    h = proof_hashes(document, proof)
    sig = mb_decode(proof.get('proofValue'))
    require(len(sig) == 64, f'proofValue decodes to {len(sig)} bytes')
    xonly = vm_xonly(proof.get('verificationMethod'))
    return {'libsecp': verify_libsecp(h['m'], xonly, sig), 'ref': verify_ref(h['m'], xonly, sig)}


def matching_proofs(previous, all_proofs):
    """VC Data Integrity 1.0 section 4.3 steps 4 and 5, section 4.5 step 3.2."""
    if previous is None:
        return []
    wanted = [previous] if isinstance(previous, str) else list(previous)
    ids = [p.get('id') for p in all_proofs]
    missing = [w for w in wanted if w not in ids]
    require(not missing, f'previousProof not found: {missing}')
    return [copy.deepcopy(p) for p in all_proofs if p.get('id') in wanted]


def verify_secured(secured: dict) -> list:
    """VC Data Integrity 1.0 section 4.4 (one proof) or 4.5 (a proof set or chain)."""
    proofs = secured.get('proof')
    base = copy.deepcopy(secured)
    base.pop('proof', None)
    if isinstance(proofs, dict):
        return [(proofs.get('id'), verify_proof(base, proofs))]
    require(isinstance(proofs, list) and proofs, 'no proof')
    out = []
    for i, proof in enumerate(proofs):
        doc = copy.deepcopy(base)
        doc['proof'] = matching_proofs(proof.get('previousProof'), proofs)
        out.append((proof.get('id') or f'proof[{i}]', verify_proof(doc, proof)))
    return out


# ------------------------------------------------------------------ the run

class Run:
    def __init__(self, root: Path, known: dict):
        self.root = root
        self.tv = root / 'TestVectors'
        self.known = known
        self.results = []  # (id, status, detail)
        self.covered = set()

    def text(self, rel: str) -> str:
        return (self.tv / rel).read_text(encoding='utf-8')

    def json(self, rel: str):
        return json.loads(self.text(rel))

    def check(self, aid: str, files, fn):
        """Runs one assertion. `fn` returns a detail string, or raises Failure or another exception."""
        observed = None
        try:
            detail, ok = fn() or '', True
        except Failure as e:
            detail, ok, observed = str(e), False, e.observed
        except Exception as e:  # noqa: BLE001
            detail, ok = f'{type(e).__name__}: {e}', False
        self.covered.update(files)
        entry = self.known.get(aid)
        if entry is None:
            status = 'PASS' if ok else 'FAIL'
            if observed is not None:
                detail = f'{detail} [observed {observed!r}]'
        elif ok:
            status = 'XPASS'
            detail = 'listed in known failures; remove the entry'
        elif entry['observed'] != observed:
            status = 'FAIL'
            detail = f'known failure changed: observed {observed!r}, recorded {entry["observed"]!r}. {detail}'
        else:
            status = 'XFAIL'
            detail = f'known failure: {detail}'
        self.results.append((aid, status, detail))

    # ---------------------------------------------------------- group K

    def group_k(self):
        pairs = [('keyPair.json', 'keyPair.json', None)]
        try:
            names = list(self.json(PSC + 'multiKeyPairs.json'))
        except Exception:  # noqa: BLE001
            names = ['keyPair1', 'keyPair2', 'keyPair3', 'keyPair4']
        pairs += [(f'multiKeyPairs.json#{n}', PSC + 'multiKeyPairs.json', n) for n in names]
        for label, rel, member in pairs:
            def pair(rel=rel, member=member):
                doc = self.json(rel)
                return doc[member] if member else doc

            def secret(rel=rel, member=member):
                p = pair(rel, member)
                return secret_key(p.get('secretKeyMultibase', p.get('privateKeyMultibase')))

            def k_name(pair=pair):
                names = sorted(pair())
                require(names == ['publicKeyMultibase', 'secretKeyMultibase'],
                        f'members {names}; the Multikey section defines secretKeyMultibase', ','.join(names))

            def k_parity(pair=pair, secret=secret):
                derived = PrivateKey(secret()).public_key.format(compressed=True)
                published = public_key(pair()['publicKeyMultibase'])
                require(derived == published,
                        f'published prefix 0x{published[0]:02x}, d*G gives 0x{derived[0]:02x}', derived.hex())

            def k_xonly(pair=pair, secret=secret):
                require(REF.pubkey_gen(secret()) == public_key(pair()['publicKeyMultibase'])[1:],
                        'reference.py pubkey_gen(d) differs from the published x-coordinate')

            self.check(f'K-PUBLIC:{label}', [rel], lambda pair=pair: public_key(pair()['publicKeyMultibase']) and '')
            self.check(f'K-SECRET:{label}', [rel], lambda secret=secret: secret() and '')
            self.check(f'K-NAME:{label}', [rel], k_name)
            self.check(f'K-XONLY:{label}', [rel], k_xonly)
            self.check(f'K-PARITY:{label}', [rel], k_parity)

    # ---------------------------------------------------------- group S

    def group_s(self, aux_table):
        for suite, f in SINGLE.items():
            p = {k: f'{suite}/{v}' for k, v in f.items()}
            canon = jcs if suite == 'bip340-jcs-2025' else rdfc
            ctx = {}

            def hexfile(key):
                return bytes.fromhex(self.text(p[key]).strip())

            def setup():
                unsigned = self.json('unsigned.json')
                kp = self.json('keyPair.json')
                ctx['unsigned'] = unsigned
                ctx['secret'] = secret_key(kp.get('secretKeyMultibase', kp.get('privateKeyMultibase')))
                ctx['vm'] = f'did:key:{kp["publicKeyMultibase"]}#{kp["publicKeyMultibase"]}'
                ctx['canonDoc'] = canon(unsigned)
                ctx['h'] = hashes(canon(self.json(p['proofConfig'])), ctx['canonDoc'])
                ctx['sig'] = hexfile('sigHex')

            def canon_doc():
                setup()
                require(ctx['canonDoc'] == (self.tv / p['canon']).read_bytes(), 'canonical document differs')

            def proof_config():
                cfg = {'type': 'DataIntegrityProof', 'cryptosuite': suite, 'created': CREATED,
                       'verificationMethod': ctx['vm'], 'proofPurpose': 'assertionMethod',
                       '@context': ctx['unsigned']['@context']}
                require(cfg == self.json(p['proofConfig']), 'proof configuration differs from its rebuild')

            def proof_canon():
                require(canon(self.json(p['proofConfig'])) == (self.tv / p['proofCanon']).read_bytes(),
                        'canonical proof configuration differs')

            def equal_hex(key, value, name):
                def fn():
                    require(hexfile(key) == value, f'{name}: file {self.text(p[key]).strip()}, computed {value.hex()}')
                return fn

            def aux():
                stated = aux_table.get(p['sigHex'])
                require(stated is not None, 'TestVectors/README.md states no aux_rand for this signature')
                require(hexfile('aux') == stated, 'aux file differs from the README value')
                ctx['aux'] = stated

            def verify(fn):
                return lambda: require(fn(ctx['h']['m'], vm_xonly(ctx['vm']), ctx['sig']), 'signature does not verify')

            def resign(fn):
                def run():
                    stated = aux_table.get(p['sigHex'])
                    require(stated is not None, 'TestVectors/README.md states no aux_rand')
                    require(fn(ctx['h']['m'], ctx['secret'], stated) == ctx['sig'], 'new signature differs')
                return run

            def proof_value():
                b58 = self.text(p['sigB58']).strip()
                require(mb_decode(b58) == ctx['sig'] and len(ctx['sig']) == 64,
                        'sigBTC58 is not z + base58btc of the 64-byte sigHex')
                require(self.json(p['signed'])['proof']['proofValue'] == b58, 'proofValue differs from sigBTC58')

            def signed_doc():
                proof = {'type': 'DataIntegrityProof', 'cryptosuite': suite, 'created': CREATED,
                         'verificationMethod': ctx['vm'], 'proofPurpose': 'assertionMethod'}
                if suite == 'bip340-jcs-2025':
                    proof['@context'] = ctx['unsigned']['@context']
                proof['proofValue'] = mb_encode(ctx['sig'])
                require(dict(ctx['unsigned'], proof=proof) == self.json(p['signed']), 'signed document differs')

            def verify_doc():
                [(_, r)] = verify_secured(self.json(p['signed']))
                require(r['libsecp'] and r['ref'], f'Verify Proof result {r}')

            self.check(f'S-CANON-DOC:{suite}', ['unsigned.json', p['canon']], canon_doc)
            if 'h' not in ctx:
                continue
            self.check(f'S-DOC-HASH:{suite}', [p['docHash']], equal_hex('docHash', ctx['h']['docHash'], 'docHash'))
            self.check(f'S-PROOF-CONFIG:{suite}', [p['proofConfig'], 'keyPair.json'], proof_config)
            self.check(f'S-PROOF-CANON:{suite}', [p['proofCanon']], proof_canon)
            self.check(f'S-PROOF-HASH:{suite}', [p['proofHash']], equal_hex('proofHash', ctx['h']['proofHash'], 'proofHash'))
            self.check(f'S-COMBINED:{suite}', [p['combined']],
                       equal_hex('combined', ctx['h']['hashData'],
                                 'hashData (proofConfigHash || transformedDocumentHash)'))
            self.check(f'S-FINAL-HASH:{suite}', [p['final']], equal_hex('final', ctx['h']['m'], 'm (SHA-256 of hashData)'))
            if 'hashData' in p:
                self.check(f'S-HASHDATA-FILE:{suite}', [p['hashData']],
                           equal_hex('hashData', ctx['h']['hashData'], 'hashData'))
            self.check(f'S-AUX:{suite}', [p['aux'], 'README.md'], aux)
            self.check(f'S-VERIFY-LIBSECP:{suite}', [p['sigHex']], verify(verify_libsecp))
            self.check(f'S-VERIFY-REF:{suite}', [p['sigHex']], verify(verify_ref))
            self.check(f'S-RESIGN-LIBSECP:{suite}', [p['sigHex'], 'README.md'], resign(sign_libsecp))
            self.check(f'S-RESIGN-REF:{suite}', [p['sigHex'], 'README.md'], resign(REF.schnorr_sign))
            self.check(f'S-PROOFVALUE:{suite}', [p['sigB58'], p['signed']], proof_value)
            self.check(f'S-SIGNED-DOC:{suite}', [p['signed']], signed_doc)
            self.check(f'S-VERIFY-PROOF:{suite}', [p['signed']], verify_doc)

    # ---------------------------------------------------------- group P

    def group_p(self, aux_table):
        for label, opt, signed_opt, key, start, temp, out in STEPS:
            files = {k: PSC + v for k, v in
                     {'opt': opt, 'signed': signed_opt, 'start': start, 'temp': temp, 'out': out}.items() if v}

            def options(files=files):
                return self.json(files['opt'])

            def signed_options(files=files):
                return self.json(files['signed'])

            def prior(files=files):
                if 'start' not in files:
                    return []
                sp = self.json(files['start'])['proof']
                return copy.deepcopy(sp) if isinstance(sp, list) else [copy.deepcopy(sp)]

            def input_doc(options=options, prior=prior):
                doc = self.json('unsigned.json')
                if options().get('previousProof') is not None:
                    doc['proof'] = matching_proofs(options()['previousProof'], prior())
                return doc

            def p_options(options=options, signed_options=signed_options):
                stripped = dict(signed_options())
                stripped.pop('proofValue')
                require(stripped == options(), 'signed proof without proofValue differs from the options file')

            def p_vm_key(options=options, key=key):
                published = self.json(PSC + 'multiKeyPairs.json')[key]['publicKeyMultibase']
                require(vm_xonly(options()['verificationMethod']) == public_key(published)[1:],
                        f'verificationMethod key differs from {key}')

            def p_temp(files=files, input_doc=input_doc):
                require(input_doc() == self.json(files['temp']), 'temporary document differs from its rebuild')

            def message(input_doc=input_doc, options=options):
                return proof_hashes(input_doc(), options())['m']

            def sig(signed_options=signed_options):
                return mb_decode(signed_options()['proofValue'])

            def p_proof_value(signed_options=signed_options, sig=sig):
                require(len(sig()) == 64, 'proofValue is not z + base58btc of 64 bytes')

            def p_verify(fn, message=message, sig=sig, options=options):
                return lambda: require(fn(message(), vm_xonly(options()['verificationMethod']), sig()),
                                       'signature does not verify')

            def p_reproduce(files=files, key=key, message=message, sig=sig):
                stated = aux_table.get(files['signed'])
                require(stated is not None, 'TestVectors/README.md states no aux_rand (not known)', 'no aux_rand')
                pair = self.json(PSC + 'multiKeyPairs.json')[key]
                secret = secret_key(pair.get('secretKeyMultibase', pair.get('privateKeyMultibase')))
                require(sign_libsecp(message(), secret, stated) == sig(), 'new signature differs', stated.hex())

            def p_signed_doc(files=files, prior=prior, signed_options=signed_options):
                doc = self.json('unsigned.json')
                doc['proof'] = prior() + [signed_options()] if prior() else signed_options()
                require(doc == self.json(files['out']), 'output document differs from its rebuild')

            self.check(f'P-OPTIONS:{label}', [files['opt'], files['signed']], p_options)
            self.check(f'P-VM-KEY:{label}', [files['opt'], PSC + 'multiKeyPairs.json'], p_vm_key)
            if 'temp' in files:
                self.check(f'P-TEMP-DOC:{label}', [files['temp']], p_temp)
            self.check(f'P-PROOFVALUE:{label}', [files['signed']], p_proof_value)
            self.check(f'P-VERIFY-LIBSECP:{label}', [files['opt']], p_verify(verify_libsecp))
            self.check(f'P-VERIFY-REF:{label}', [files['opt']], p_verify(verify_ref))
            self.check(f'P-REPRODUCE:{label}', [files['signed'], 'README.md'], p_reproduce)
            self.check(f'P-SIGNED-DOC:{label}', [files['out']], p_signed_doc)

        all_files = [PSC + s[i] for s in STEPS for i in (2, 5, 6) if s[i]]

        def same_proof_value():
            seen, bad = {}, []
            for rel in all_files:
                doc = self.json(rel)
                ps = doc.get('proof', doc)
                for pr in ps if isinstance(ps, list) else [ps]:
                    k = pr.get('id') or pr.get('verificationMethod')
                    if seen.setdefault(k, pr['proofValue']) != pr['proofValue']:
                        bad.append(f'{rel}: {k}')
            require(not bad, f'proofValue differs: {bad}')
            return f'{len(seen)} proofs'

        self.check('P-PROOFVALUE-SAME:proof-set-chain', all_files, same_proof_value)
        for s in STEPS:
            rel = PSC + s[6]

            def verify_doc(rel=rel):
                results = verify_secured(self.json(rel))
                bad = [pid for pid, r in results if not (r['libsecp'] and r['ref'])]
                require(not bad, f'proofs that fail: {bad}')
                return f'{len(results)} proofs verify with libsecp256k1 and reference.py'

            self.check(f'P-VERIFY-DOC:{s[6]}', [rel], verify_doc)

    # ---------------------------------------------------------- group PIN

    def group_pin(self):
        for rel, value in PIN_FILES.items():
            def fn(rel=rel, value=value):
                require((self.tv / rel).read_bytes() == value.encode('ascii'), 'file differs from the pinned value')
            self.check(f'PIN:{rel}', [rel], fn)
        for rel, value in PIN_PROOF_VALUES.items():
            def fn(rel=rel, value=value):
                require(self.json(rel)['proof']['proofValue'] == value, 'proofValue differs from the pinned value')
            self.check(f'PIN-PROOFVALUE:{rel}', [rel], fn)
        for rel, value in PIN_PUBLIC_KEY.items():
            def fn(rel=rel, value=value):
                require(self.json(rel)['publicKeyMultibase'] == value, 'publicKeyMultibase differs from the pinned value')
            self.check(f'PIN-PUBLIC-KEY:{rel}', [rel], fn)

    # ---------------------------------------------------------- group N

    def group_n(self):
        neg_dir = self.tv / 'negative'
        manifest = neg_dir / 'manifest.json'
        if not neg_dir.exists():
            return 'skipped (negative/ not present)'
        try:
            vectors = json.loads(manifest.read_text(encoding='utf-8'))['vectors']
        except Exception as e:  # noqa: BLE001
            self.check('N-MANIFEST', [], lambda e=e: require(False, f'{manifest}: {e}'))
            return 'manifest error'
        self.covered.add('negative/manifest.json')
        for v in vectors:
            # Each verifier must give the expected result. Thus a reject vector fails if one verifier accepts it.
            def fn(v=v):
                require(v.get('expected') in ('accept', 'reject'), f'expected is {v.get("expected")!r}')
                # A file that is missing or is not JSON fails the assertion. It is not a "reject" result.
                secured = json.loads((neg_dir / v['file']).read_text(encoding='utf-8'))
                try:
                    results = verify_secured(secured)
                    got = {name: 'accept' if all(r[name] for _, r in results) else 'reject' for name in ('libsecp', 'ref')}
                except Exception:  # noqa: BLE001
                    got = {'libsecp': 'reject', 'ref': 'reject'}
                observed = ', '.join(f'{name} {result}' for name, result in got.items())
                require(all(result == v['expected'] for result in got.values()),
                        f'expected {v["expected"]}, got {observed}', observed)
            self.check(f'N:{v.get("id")}', [f'negative/{v.get("file")}'], fn)
        return f'{len(vectors)} vectors'

    # ---------------------------------------------------------- group F

    def group_f(self, readme: str | None, aux_table: dict):
        files = sorted(p.relative_to(self.tv).as_posix() for p in self.tv.rglob('*') if p.is_file())
        # The vector generator owns these folders, and `generate.ts --check` checks each of their files.
        files = [rel for rel in files if not rel.startswith(GENERATED_SETS)]
        vector_files = [rel for rel in files if rel != 'README.md' and not rel.startswith('negative/')]
        html = (self.root / 'index.html').read_text(encoding='utf-8')
        for target in sorted(set(re.findall(r'data-include="([^"]+)"', html))):
            self.check(f'F-INCLUDE:{target}', [], lambda t=target: require((self.root / t).is_file(), 'file not found'))
        for rel in vector_files:
            def ascii_lf(rel=rel):
                raw = (self.tv / rel).read_bytes()
                require(raw and all(32 <= b < 127 or b == 10 for b in raw), 'empty, or not printable ASCII and LF')
            self.check(f'F-ASCII:{rel}', [], ascii_lf)
            self.check(f'F-README:{rel}', ['README.md'],
                       lambda rel=rel: require(readme is not None and f'`{rel}`' in readme, 'README does not name the file'))
        for sig in [f'{s}/{f["sigHex"]}' for s, f in SINGLE.items()] + [PSC + s[2] for s in STEPS]:
            self.check(f'F-README-AUX:{sig}', ['README.md'],
                       lambda sig=sig: require(sig in aux_table, 'README has no aux_rand row for this signature'))
        for rel in files:
            self.check(f'F-COVERED:{rel}', [],
                       lambda rel=rel: require(rel in self.covered, 'no assertion reads this file'))
        return sum(1 for rel in files if rel in self.covered), len(files)


def parse_aux_table(readme: str | None) -> dict:
    """Reads the rows of the section '## aux_rand of each signature' in TestVectors/README.md.

    Row form: | `path` | key | `64 hex digits` |. A row with no hex value states that aux_rand is not known.
    """
    table = {}
    if readme is None:
        return table
    section = re.search(r'^## aux_rand of each signature\n(.*?)(?=^## |\Z)', readme, re.M | re.S)
    for line in (section.group(1) if section else '').splitlines():
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        m = re.fullmatch(r'`([^`]+)`', cells[0]) if line.startswith('|') else None
        if m:
            aux = re.fullmatch(r'`([0-9A-Fa-f]{64})`', cells[-1])
            table[m.group(1)] = bytes.fromhex(aux.group(1)) if aux else None
    return table


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--root', type=Path, default=Path('.'), help='repository root (holds index.html and TestVectors/)')
    ap.add_argument('--known-failures', type=Path, required=True)
    args = ap.parse_args(argv)
    root = args.root.resolve()

    # One entry for each defect: a "reason", and the "observed" value of each assertion that the defect fails.
    entries = json.loads(args.known_failures.read_text(encoding='utf-8'))
    known = {aid: {'reason': e.get('reason'), 'observed': observed}
             for e in entries for aid, observed in e['observed'].items()}
    run = Run(root, known)

    run.check('REF:reference.py', [], lambda: require(REF_DIGEST == REFERENCE_SHA256, f'SHA-256 {REF_DIGEST}'))
    for url, (got, want) in CONTEXT_DIGESTS.items():
        run.check(f'CTX:{url}', [], lambda got=got, want=want: require(got == want, f'SHA-256 {got}, manifest {want}'))

    readme_path = run.tv / 'README.md'
    readme = readme_path.read_text(encoding='utf-8') if readme_path.is_file() else None
    aux_table = parse_aux_table(readme)
    run.group_k()
    run.group_s({k: v for k, v in aux_table.items() if v is not None})
    run.group_p({k: v for k, v in aux_table.items() if v is not None})
    run.group_pin()
    n_note = run.group_n()
    covered, total = run.group_f(readme, aux_table)

    emitted = {aid for aid, _, _ in run.results}
    for aid, entry in known.items():
        if aid.startswith(('PIN', 'REF', 'CTX')):
            run.results.append((f'KF-FORBIDDEN:{aid}', 'FAIL', 'a PIN, REF or CTX assertion cannot be a known failure'))
        elif aid not in emitted:
            run.results.append((f'KF-STALE:{aid}', 'FAIL', 'no assertion has this ID; remove the entry'))
        elif not entry.get('reason'):
            run.results.append((f'KF-ENTRY:{aid}', 'FAIL', 'the entry needs a reason'))

    for aid, status, detail in run.results:
        print(f'{status:<5} {aid}' + (f'  {detail}' if detail else ''))
    counts = {s: sum(1 for _, st, _ in run.results if st == s) for s in ('PASS', 'FAIL', 'XFAIL', 'XPASS')}
    pins = [st for aid, st, _ in run.results if aid.startswith('PIN')]
    print()
    print('summary: ' + ', '.join(f'{k} {v}' for k, v in counts.items()))
    print(f'coverage: {covered} of {total} files')
    print(f'pins: {sum(1 for st in pins if st == "PASS")} of {len(pins)} PASS')
    print(f'group N: {n_note}')
    failed = counts['FAIL'] + counts['XPASS']
    print('result: ' + ('PASS' if not failed else 'FAIL'))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
