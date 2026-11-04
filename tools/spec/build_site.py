#!/usr/bin/env python3
"""Make the static site for GitHub Pages from a rendered index.html.

The script copies the files of a git commit into a new directory and puts the
rendered specification in place of index.html. Each file of the repository
keeps its URL, for example the files of TestVectors/ that the specification
names. The rendered file is copied byte for byte.

The rendered specification must load no script from another origin, with one
exception: the W3C script fixup.js, which ReSpec adds to the rendered
document. That script gives the sidebar table of contents and the dark mode
of a W3C page. The script fails if the rendered file loads another remote
script.

The script makes no network request.

Run: python -I -B tools/spec/build_site.py --html <rendered.html> --out <new directory>
"""
from __future__ import annotations

import argparse
import io
import subprocess
import sys
import tarfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

ALLOWED = {'https://www.w3.org/scripts/TR/2021/fixup.js'}


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.src = []

    def handle_starttag(self, tag, attrs):
        src = dict(attrs).get('src')
        if tag == 'script' and src is not None:
            self.src.append(src)


def remote(src: str) -> bool:
    parts = urlsplit(src)
    return bool(parts.scheme or parts.netloc)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--html', type=Path, required=True, help='rendered specification')
    ap.add_argument('--out', type=Path, required=True, help='site directory (must not exist)')
    ap.add_argument('--repo', type=Path, default=Path('.'), help='git repository (default: .)')
    ap.add_argument('--ref', default='HEAD', help='commit to copy (default: HEAD)')
    args = ap.parse_args(argv)

    html = args.html.read_bytes()
    parser = Scripts()
    parser.feed(html.decode('utf-8'))
    scripts = [src for src in parser.src if remote(src)]
    bad = [src for src in scripts if src not in ALLOWED]
    for src in bad:
        print(f'FAIL  remote script: {src}')
    if bad:
        print('result: FAIL')
        return 1

    if args.out.exists():
        print(f'error: {args.out} exists')
        return 2
    tar = subprocess.run(['git', '-C', str(args.repo), 'archive', '--format=tar', args.ref],
                         check=True, capture_output=True).stdout
    args.out.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(tar)) as archive:
        archive.extractall(args.out, filter='data')
    (args.out / 'index.html').write_bytes(html)

    files = sum(1 for p in args.out.rglob('*') if p.is_file())
    print(f'site: {files} files of {args.ref}, with the rendered index.html')
    print(f'remote scripts: {len(scripts)} allowed, 0 other')
    print('result: PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
