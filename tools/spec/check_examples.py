#!/usr/bin/env python3
"""Parse check of the inline JSON examples in index.html.

Each <pre class="example"> with no data-include attribute and with text that
starts with { or [ must parse as JSON. The vector job checks the included
files. Each example is one assertion, with the ID EXAMPLE:<title> (white space
in the title is folded), so that the ID does not change when lines move.

Run: python -I -B tools/spec/check_examples.py --html index.html --expected tools/spec/expected-failures.json
"""
from __future__ import annotations

import argparse
import json
import sys
from html.parser import HTMLParser
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from results import Results, require  # noqa: E402


class Examples(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.current = None
        self.examples = []  # (line, title, text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'pre' and 'example' in (a.get('class') or '').split() and 'data-include' not in a:
            self.current = [self.getpos()[0], ' '.join((a.get('title') or '').split()), '']

    def handle_endtag(self, tag):
        if self.current is not None and tag == 'pre':
            self.examples.append(tuple(self.current))
            self.current = None

    def handle_data(self, data):
        if self.current is not None:
            self.current[2] += data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--html', type=Path, required=True, help='source specification (index.html)')
    ap.add_argument('--expected', type=Path, required=True, help='expected-failure list')
    args = ap.parse_args(argv)

    page = Examples()
    page.feed(args.html.read_text(encoding='utf-8'))
    res = Results(args.expected, 'EXAMPLE:')
    seen, skipped = {}, []
    for line, title, text in page.examples:
        seen[title] = seen.get(title, 0) + 1
        aid = f'EXAMPLE:{title or "(no title)"}' + (f' ({seen[title]})' if seen[title] > 1 else '')
        if not text.strip().startswith(('{', '[')):
            skipped.append(f'{aid} (line {line})')
            continue

        def parse(text=text, line=line):
            try:
                json.loads(text)
            except json.JSONDecodeError as e:
                require(False, f'line {line}: {e}', e.msg)
            return f'line {line}'
        res.check(aid, parse)
    return res.report([f'inline examples: {len(page.examples)}, not JSON and not checked: {len(skipped)}']
                      + [f'  not checked: {s}' for s in skipped])


if __name__ == '__main__':
    sys.exit(main())
