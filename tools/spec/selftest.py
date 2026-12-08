#!/usr/bin/env python3
"""Self-test for check_links.py and check_examples.py.

Each case writes a small fixture in a scratch directory, runs one check on it,
and compares the exit code and the status of each assertion with the expected
values. A dead link and a bad example must fail. The strict list must fail on
a listed assertion that passes, on a stale entry, and on a changed failure.

Run: python -I -B tools/spec/selftest.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

GOOD = 'LINK:https://www.w3.org/TR/vc-data-integrity/#add-proof-set-chain'
FRAGMENT = 'LINK:https://www.w3.org/TR/vc-data-integrity/#no-such-id'
PATH = 'LINK:https://www.w3.org/TR/vc-data-integrity/chain#add-proof-set/chain'
LINKS = f'''<html><body>
<a href="{GOOD[5:]}">good pinned link</a>
<a href="{FRAGMENT[5:]}">dead fragment</a>
<a href="{PATH[5:]}">dead path</a>
<a href="#top">internal link, which the ReSpec render checks</a>
<a href="https://example.com/#anything">document that is not pinned</a>
</body></html>
'''
EXAMPLES = '''<html><body>
<pre class="example" title="Good">{"a": 1}</pre>
<pre class="example" title="Bad">{a: 1}</pre>
<pre class="example" title="Included" data-include="x.json"></pre>
<pre class="example" title="Text">not JSON</pre>
</body></html>
'''
NO_QUOTES = 'Expecting property name enclosed in double quotes'

# name, tool, fixture, {listed assertion ID: observed value}, exit code, {assertion ID: status}
CASES = [
    ('DEAD-LINK', 'check_links.py', LINKS, {}, 1, {GOOD: 'PASS', FRAGMENT: 'FAIL', PATH: 'FAIL'}),
    ('LINK-LIST', 'check_links.py', LINKS, {FRAGMENT: 'fragment', PATH: 'path'}, 0,
     {GOOD: 'PASS', FRAGMENT: 'XFAIL', PATH: 'XFAIL'}),
    ('LINK-XPASS', 'check_links.py', LINKS, {FRAGMENT: 'fragment', PATH: 'path', GOOD: 'fragment'}, 1,
     {GOOD: 'XPASS'}),
    ('BAD-EXAMPLE', 'check_examples.py', EXAMPLES, {}, 1, {'EXAMPLE:Good': 'PASS', 'EXAMPLE:Bad': 'FAIL'}),
    ('EXAMPLE-LIST', 'check_examples.py', EXAMPLES, {'EXAMPLE:Bad': NO_QUOTES}, 0,
     {'EXAMPLE:Good': 'PASS', 'EXAMPLE:Bad': 'XFAIL'}),
    ('EXAMPLE-CHANGED', 'check_examples.py', EXAMPLES, {'EXAMPLE:Bad': 'Extra data'}, 1, {'EXAMPLE:Bad': 'FAIL'}),
    ('EXAMPLE-STALE', 'check_examples.py', EXAMPLES, {'EXAMPLE:Bad': NO_QUOTES, 'EXAMPLE:Gone': 'Extra data'}, 1,
     {'EF-STALE:EXAMPLE:Gone': 'FAIL'}),
]


def run(tool, fixture, listed, tmp: Path):
    html, expected = tmp / 'fixture.html', tmp / 'expected.json'
    html.write_text(fixture, encoding='utf-8')
    expected.write_text(json.dumps([{'reason': 'self-test', 'observed': listed}]), encoding='utf-8')
    r = subprocess.run([sys.executable, '-I', '-B', str(HERE / tool), '--html', str(html), '--expected', str(expected)],
                       capture_output=True, text=True)
    status = {m.group(2): m.group(1) for m in re.finditer(r'^(PASS|FAIL|XFAIL|XPASS) +(\S.*?)(?:  |$)', r.stdout, re.M)}
    return r.returncode, status, r.stdout


def main() -> int:
    bad = 0
    with tempfile.TemporaryDirectory(prefix='spec-selftest-') as tmp:
        for name, tool, fixture, listed, code, want in CASES:
            got_code, status, out = run(tool, fixture, listed, Path(tmp))
            wrong = [f'{aid}: {status.get(aid, "missing")}, expected {st}' for aid, st in want.items() if status.get(aid) != st]
            if got_code != code:
                wrong.insert(0, f'exit {got_code}, expected {code}')
            if 'result: ' not in out:
                wrong.insert(0, 'no result line (the tool stopped with an error)')
            bad += bool(wrong)
            print(f'{"FAIL" if wrong else "PASS":<5} {name}  ' + ('; '.join(wrong) if wrong else f'exit {got_code}'))
    print()
    print(f'cases: {len(CASES) - bad} of {len(CASES)} PASS')
    print('result: ' + ('PASS' if not bad else 'FAIL'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
