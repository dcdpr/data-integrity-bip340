#!/usr/bin/env python3
"""Offline link check of the rendered specification.

The check reads the HTML that ReSpec writes and makes no network request.
Each link into a pinned document (tools/spec/anchors/) must use the URL of
that document, and its fragment must be an id of that document. Each unique
href is one assertion, with the ID LINK:<href>.

Internal links (#id) are not checked here: the ReSpec render stops on a dead
internal link (lint rule local-refs-exist, with the option -w). Links to
documents that are not pinned are not checked; the output counts them.

Run: python -I -B tools/spec/check_links.py --html <rendered.html> --expected tools/spec/expected-failures.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from results import Results, require  # noqa: E402


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs = Counter()

    def handle_starttag(self, tag, attrs):
        href = dict(attrs).get('href')
        if tag == 'a' and href and not href.startswith('#'):
            self.hrefs[href] += 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--html', type=Path, required=True, help='rendered specification')
    ap.add_argument('--expected', type=Path, required=True, help='expected-failure list')
    args = ap.parse_args(argv)

    page = Links()
    page.feed(args.html.read_text(encoding='utf-8'))
    docs = [json.loads(p.read_text(encoding='utf-8')) for p in sorted((HERE / 'anchors').glob('*.json'))]
    if not docs:
        ap.error('no id list in tools/spec/anchors/; run tools/spec/make_anchors.py first')
    res = Results(args.expected, 'LINK:')
    other = Counter()

    for href, places in sorted(page.hrefs.items()):
        where = f'{places} place' + ('s' if places > 1 else '')
        base, _, frag = href.partition('#')
        # A pinned document owns each URL below its link, with or without the last slash.
        doc = next((d for d in docs if (base + '/').startswith(d['link'])), None)
        if doc is None:
            other[base] += places
            continue

        def pinned(base=base, frag=unquote(frag), doc=doc, where=where):
            require(base in (doc['link'], doc['link'].rstrip('/')),
                    f'the path is not the pinned document {doc["link"]} ({where})', 'path')
            require(not frag or frag in doc['ids'], f'no id {frag!r} in {doc["source"]} ({where})', 'fragment')
            return where
        res.check(f'LINK:{href}', pinned)

    return res.report([
        f'external links: {sum(page.hrefs.values())} ({sum(other.values())} to '
        f'{len(other)} documents that are not pinned and not checked)',
        f'pinned documents: {", ".join(d["source"] for d in docs)}',
    ])


if __name__ == '__main__':
    sys.exit(main())
