#!/usr/bin/env python3
"""Makes the id lists in tools/spec/anchors/ for check_links.py.

This script uses the network. Run it only to add or update a pinned document,
then commit the changed lists. check_links.py reads the lists and makes no
network request.

Each list holds the URL that index.html links to, the dated source URL, the
SHA-256 of the fetched HTML, and the ids of the document. The ids that start
with ref-for- are left out: ReSpec gives such an id to each use of a defined
term. A link to one of them fails the link check.

Run: python -I -B tools/spec/make_anchors.py
"""
from __future__ import annotations

import hashlib
import json
import sys
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

HERE = Path(__file__).resolve().parent

# name: (URL in index.html, dated source)
DOCS = {
    'vc-data-integrity': ('https://www.w3.org/TR/vc-data-integrity/',
                          'https://www.w3.org/TR/2025/REC-vc-data-integrity-20250515/'),
    'vc-data-integrity-1.1': ('https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261116/',
                              'https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261116/'),
    'cid-1.0': ('https://www.w3.org/TR/cid-1.0/', 'https://www.w3.org/TR/2025/REC-cid-1.0-20250515/'),
    'rdf-canon': ('https://www.w3.org/TR/rdf-canon/', 'https://www.w3.org/TR/2024/REC-rdf-canon-20240521/'),
}


class Ids(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        self.ids.update(v for k, v in attrs if k == 'id' and v and not v.startswith('ref-for-'))


def main() -> int:
    out = HERE / 'anchors'
    out.mkdir(exist_ok=True)
    for name, (link, source) in DOCS.items():
        req = urllib.request.Request(source, headers={'User-Agent': 'make_anchors.py'})
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
        parser = Ids()
        parser.feed(raw.decode('utf-8'))
        doc = {'link': link, 'source': source, 'sha256': hashlib.sha256(raw).hexdigest(), 'ids': sorted(parser.ids)}
        (out / f'{name}.json').write_text(json.dumps(doc, indent=1) + '\n', encoding='utf-8')
        print(f'{name}: {len(doc["ids"])} ids, SHA-256 {doc["sha256"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
