#!/usr/bin/env python3
"""Mutation self-test for tools/vectors/check.py.

A check that cannot fail gives no protection. For each vector file in
TestVectors/ (README.md, negative/, and the generated sets excluded), the self-test changes one
character of one value in a scratch copy of the repository and runs check.py
on the copy. check.py must reject each mutant with a FAIL line. This shows
that check.py reads each file and that the check can fail.

The self-test also runs 6 more cases:
  PIN          each PIN assertion must fail for the mutant of its file. Thus
               the deployed bytes of the 2025 cryptosuites cannot change with
               no warning.
  EMPTY-FILE   an empty TestVectors/x.txt must fail, because each file must
               have an assertion
  ODD-KEY      a valid key pair with an odd Y (prefix 0x03) must pass group K.
               did:btcr2 (a DID method, another specification) uses secp256k1
               keys with an odd Y, so a rule that rejects 0x03 keys breaks it.
  WRONG-SECRET a key pair whose secret key is not the key of its public key
               must fail group K
  ONE-VERIFIER a reject vector that only one verifier accepts must fail
               group N. Two correct BIP340 verifiers give the same result, so
               the case replaces one verifier with a function that accepts
               every signature.
  STRICT-LIST  the known-failure list is strict: a listed PIN or REF assertion,
               a listed assertion that passes, an ID that no assertion has,
               and an entry with no reason must each fail

Run: python -I -B tools/vectors/mutate.py --root .
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import base58

HERE = Path(__file__).resolve().parent
# Folders of TestVectors/ that the vector generator makes and checks (the same value as in check.py).
GENERATED_SETS = ('v0.2.0/',)
# A valid Multikey pair whose public key has an odd Y (SEC 1 prefix 0x03). The secret key is the number 6.
ODD_KEY = {'publicKeyMultibase': 'zQ3shwsKjaUybhiRNQxfVhgov8p2azuk11Sw1QRNTUx2FmRZP',
           'secretKeyMultibase': 'z3vLTztfd4SjVQVf9WfKUYKsCdtUznWH7f2rzpGFnFLtyCjf'}
# Runs check.py with the verifier function sys.argv[2] replaced by a function that accepts every signature.
ACCEPT_ALL = ('import sys; sys.path.insert(0, sys.argv[1]); import check; '
              'setattr(check, sys.argv[2], lambda msg, xonly, sig: True); sys.exit(check.main(sys.argv[3:]))')


def change_one_value(path: Path) -> str:
    """Replaces one character of the file with '1' (with '2' if it is '1'). Returns a description of the change.

    The character is the middle one of the longest run of letters and digits. In each vector file, that run is
    a value (a hash, a signature, a key, or a word of the credential), not a member name. '1' and '2' are valid
    in hex, in base58btc and in text. Thus the mutant still parses, and only one value differs.
    """
    raw = path.read_bytes()
    run = max(re.finditer(rb'[0-9A-Za-z]+', raw), key=lambda m: len(m.group()))
    i = (run.start() + run.end()) // 2
    new = b'2' if raw[i:i + 1] == b'1' else b'1'
    path.write_bytes(raw[:i] + new + raw[i + 1:])
    return f'byte {i}: {raw[i:i + 1].decode()} to {new.decode()}'


def scratch_copy(root: Path, base: Path) -> Path:
    base.mkdir(parents=True)
    shutil.copy2(root / 'index.html', base / 'index.html')
    shutil.copytree(root / 'TestVectors', base / 'TestVectors')
    return base


def run_check(root: Path, copy: Path, accept_all=None, known_failures=None) -> dict:
    """Runs check.py on a copy. Returns the exit code, the result, and the status of each assertion.

    If `accept_all` names a verifier function of check.py, that function accepts every signature in this run.
    `known_failures` replaces the list of the repository.
    """
    program = [str(HERE / 'check.py')] if accept_all is None else ['-c', ACCEPT_ALL, str(HERE), accept_all]
    r = subprocess.run([sys.executable, '-I', '-B', *program, '--root', str(copy),
                        '--known-failures', str(known_failures or root / 'tools/vectors/known-failures.json')],
                       capture_output=True, text=True)
    status = {aid: st for st, aid in re.findall(r'^(PASS|FAIL|XFAIL|XPASS) +(\S+)', r.stdout, re.M)}
    result = re.search(r'^result: (PASS|FAIL)$', r.stdout, re.M)
    return {'code': r.returncode, 'status': status, 'result': result.group(1) if result else None,
            'failed': [aid for aid, st in status.items() if st in ('FAIL', 'XPASS')],
            'stderr': (r.stderr.strip().splitlines() or [''])[-1]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--root', type=Path, default=Path('.'), help='repository root (holds index.html and TestVectors/)')
    root = ap.parse_args(argv).root.resolve()
    tv = root / 'TestVectors'
    vector_files = sorted(p.relative_to(tv).as_posix() for p in tv.rglob('*')
                          if p.is_file() and p.name != 'README.md'
                          and not p.relative_to(tv).as_posix().startswith(('negative/', *GENERATED_SETS)))

    with tempfile.TemporaryDirectory(prefix='mutate-') as tmp:
        tmp = Path(tmp)
        baseline = run_check(root, scratch_copy(root, tmp / 'baseline'))
        if baseline['code'] != 0 or baseline['result'] != 'PASS':
            print(f'ERROR baseline: check.py does not pass on the unchanged copy (exit {baseline["code"]}, '
                  f'failed {baseline["failed"][:5]}, {baseline["stderr"]})')
            return 1

        def mutant(i_rel):
            i, rel = i_rel
            copy = scratch_copy(root, tmp / f'm{i}')
            what = change_one_value(copy / 'TestVectors' / rel)
            return rel, run_check(root, copy), what

        with ThreadPoolExecutor() as pool:
            results = list(pool.map(mutant, enumerate(vector_files)))

        rejected, failed_pins = 0, set()
        for rel, run, what in results:
            ids = run['failed']
            if run['code'] == 1 and run['result'] == 'FAIL':
                rejected += 1
                failed_pins.update(a for a in ids if a.startswith('PIN'))
                print(f'REJECTED {rel}  ({what}) {len(ids)} FAIL: {", ".join(ids[:4])}' + (', ...' if len(ids) > 4 else ''))
            else:
                print(f'ACCEPTED {rel}  ({what}) exit {run["code"]}, result {run["result"]}, {run["stderr"]}')

        # PIN: each PIN assertion fails for the mutant of its file (a mutant changes one file only).
        pins = {a for a in baseline['status'] if a.startswith('PIN')}
        extra = [('PIN', bool(pins) and failed_pins == pins, f'{len(failed_pins)} of {len(pins)} PIN assertions fail')]

        # EMPTY-FILE: an empty file with no assertion fails.
        copy = scratch_copy(root, tmp / 'empty')
        (copy / 'TestVectors' / 'x.txt').write_bytes(b'')
        r = run_check(root, copy)
        need = ['F-ASCII:x.txt', 'F-README:x.txt', 'F-COVERED:x.txt']
        ok = r['code'] == 1 and all(r['status'].get(a) == 'FAIL' for a in need)
        extra.append(('EMPTY-FILE', ok, f'exit {r["code"]}; ' + ', '.join(f'{a} {r["status"].get(a)}' for a in need)))

        # ODD-KEY: a valid 0x03 key pair passes group K, and the check passes as a whole.
        copy = scratch_copy(root, tmp / 'odd')
        mk = copy / 'TestVectors' / 'proof-set-chain' / 'multiKeyPairs.json'
        pairs = json.loads(mk.read_text(encoding='utf-8'))
        pairs['mutateOddKey'] = ODD_KEY
        mk.write_text(json.dumps(pairs, indent=2) + '\n', encoding='utf-8')
        r = run_check(root, copy)
        prefix = base58.b58decode(ODD_KEY['publicKeyMultibase'][1:])[2]
        need = [f'K-{k}:multiKeyPairs.json#mutateOddKey' for k in ('PUBLIC', 'SECRET', 'NAME', 'XONLY', 'PARITY')]
        ok = prefix == 3 and r['code'] == 0 and all(r['status'].get(a) == 'PASS' for a in need)
        extra.append(('ODD-KEY', ok, f'key prefix 0x{prefix:02x}; exit {r["code"]}; 5 group K assertions: '
                      + ', '.join(r['status'].get(a, 'missing') for a in need)))

        # WRONG-SECRET: the same pair with the secret key 7 fails the 2 comparisons of group K.
        pairs['mutateOddKey'] = dict(ODD_KEY, secretKeyMultibase=ODD_KEY['secretKeyMultibase'][:-1] + 'g')
        mk.write_text(json.dumps(pairs, indent=2) + '\n', encoding='utf-8')
        r = run_check(root, copy)
        ok = r['code'] == 1 and all(r['status'].get(a) == 'FAIL' for a in need[3:])
        extra.append(('WRONG-SECRET', ok, f'exit {r["code"]}; ' + ', '.join(f'{a} {r["status"].get(a)}' for a in need[3:])))

        # ONE-VERIFIER: a reject vector fails group N if one verifier accepts it.
        # The reject vector is signedJCS.json with one changed character in its proofValue. The case adds it to
        # TestVectors/negative/ of the copy. The first run uses the 2 real verifiers, and the check must pass.
        copy = scratch_copy(root, tmp / 'one')
        neg = copy / 'TestVectors' / 'negative'
        neg.mkdir(exist_ok=True)
        shutil.copy2(tv / 'bip340-jcs-2025' / 'signedJCS.json', neg / 'mutate-one-verifier.json')
        change_one_value(neg / 'mutate-one-verifier.json')
        manifest_path = neg / 'manifest.json'
        manifest = json.loads(manifest_path.read_text(encoding='utf-8')) if manifest_path.is_file() else {'vectors': []}
        manifest['vectors'].append({'id': 'one-verifier', 'file': 'mutate-one-verifier.json', 'expected': 'reject'})
        manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
        aid = 'N:one-verifier'
        runs = {name: run_check(root, copy, name) for name in (None, 'verify_libsecp', 'verify_ref')}
        ok = runs[None]['code'] == 0 and runs[None]['status'].get(aid) == 'PASS' \
            and all(r['code'] == 1 and r['status'].get(aid) == 'FAIL' for name, r in runs.items() if name)
        extra.append(('ONE-VERIFIER', ok, '; '.join(f'{name or "real verifiers"}: exit {r["code"]}, '
                                                    f'{aid} {r["status"].get(aid)}' for name, r in runs.items())))

        # STRICT-LIST: the unchanged copy, with 2 more entries in the known-failure list.
        pin = sorted(pins)[0]
        entries = json.loads((root / 'tools/vectors/known-failures.json').read_text(encoding='utf-8'))
        entries += [{'reason': 'self-test', 'observed': dict.fromkeys(
                        [pin, 'REF:reference.py', 'K-PUBLIC:keyPair.json', 'NO-ASSERTION'], '')},
                    {'reason': '', 'observed': {'K-SECRET:keyPair.json': ''}}]
        (tmp / 'strict-list.json').write_text(json.dumps(entries), encoding='utf-8')
        r = run_check(root, tmp / 'baseline', known_failures=tmp / 'strict-list.json')
        need = {f'KF-FORBIDDEN:{pin}': 'FAIL', 'KF-FORBIDDEN:REF:reference.py': 'FAIL', 'K-PUBLIC:keyPair.json': 'XPASS',
                'KF-STALE:NO-ASSERTION': 'FAIL', 'KF-ENTRY:K-SECRET:keyPair.json': 'FAIL'}
        ok = r['code'] == 1 and all(r['status'].get(a) == st for a, st in need.items())
        extra.append(('STRICT-LIST', ok, f'exit {r["code"]}; ' + ', '.join(f'{a} {r["status"].get(a)}' for a in need)))

    print()
    for name, ok, detail in extra:
        print(f'{"PASS" if ok else "FAIL":<8} {name}  {detail}')
    extra_ok = sum(1 for _, ok, _ in extra if ok)
    passed = rejected == len(vector_files) and extra_ok == len(extra)
    print()
    print(f'mutants: {rejected} of {len(vector_files)} rejected')
    print(f'extra cases: {extra_ok} of {len(extra)} PASS')
    print('result: ' + ('PASS' if passed else 'FAIL'))
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
