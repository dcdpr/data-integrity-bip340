"""Assertion results and the strict expected-failure list of the spec checks.

The list has the form of tools/vectors/known-failures.json: one entry for each
defect, with a "reason" that states the defect and its correction, and the
"observed" value of each assertion that the defect fails. A listed assertion
gives XFAIL if it fails with the recorded "observed" value. A listed assertion
that passes gives XPASS, so the change that corrects a defect must remove its
entry. A FAIL or an XPASS gives exit code 1.

Each tool reads only the assertions whose ID starts with its prefix, so that
check_links.py (LINK:) and check_examples.py (EXAMPLE:) share one file.
"""
from __future__ import annotations

import json
from pathlib import Path


class Failure(Exception):
    def __init__(self, detail, observed=None):
        super().__init__(detail)
        self.observed = observed


def require(ok, detail, observed=None):
    if not ok:
        raise Failure(detail, observed)


class Results:
    def __init__(self, expected_path: Path, prefix: str):
        entries = json.loads(expected_path.read_text(encoding='utf-8'))
        self.expected = {aid: {'reason': e.get('reason'), 'observed': observed}
                         for e in entries for aid, observed in e['observed'].items() if aid.startswith(prefix)}
        self.results = []  # (id, status, detail)

    def check(self, aid: str, fn):
        observed = None
        try:
            detail, ok = fn(), True
        except Failure as e:
            detail, ok, observed = str(e), False, e.observed
        entry = self.expected.get(aid)
        if entry is None:
            status = 'PASS' if ok else 'FAIL'
        elif ok:
            status, detail = 'XPASS', 'listed in expected failures; remove the entry'
        elif entry['observed'] != observed:
            status = 'FAIL'
            detail = f'expected failure changed: observed {observed!r}, recorded {entry["observed"]!r}. {detail}'
        else:
            status, detail = 'XFAIL', f'expected failure: {detail}'
        self.results.append((aid, status, detail))

    def report(self, notes=()) -> int:
        emitted = {aid for aid, _, _ in self.results}
        for aid, entry in self.expected.items():
            if aid not in emitted:
                self.results.append((f'EF-STALE:{aid}', 'FAIL', 'no assertion has this ID; remove the entry'))
            elif not entry['reason']:
                self.results.append((f'EF-ENTRY:{aid}', 'FAIL', 'the entry needs a reason'))
        for aid, status, detail in self.results:
            print(f'{status:<5} {aid}' + (f'  {detail}' if detail else ''))
        counts = {s: sum(1 for _, st, _ in self.results if st == s) for s in ('PASS', 'FAIL', 'XFAIL', 'XPASS')}
        print()
        print('summary: ' + ', '.join(f'{k} {v}' for k, v in counts.items()))
        for line in notes:
            print(line)
        failed = counts['FAIL'] + counts['XPASS']
        print('result: ' + ('PASS' if not failed else 'FAIL'))
        return 1 if failed else 0
