#!/usr/bin/env python3
"""Check that every relative link and image in the repository's Markdown files resolves.

Run from anywhere:  python3 tools/check_links.py
Exit code 1 if anything is missing. Use it before pushing, and after adding screenshots.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r'(!?)\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)')

missing_images, missing_links = [], []
for md in sorted(ROOT.rglob('*.md')):
    in_fence = False
    for n, line in enumerate(md.read_text(encoding='utf-8').splitlines(), 1):
        if line.strip().startswith('```'):
            in_fence = not in_fence
        if in_fence:
            continue
        for bang, target in LINK.findall(line):
            if re.match(r'^(https?:|mailto:|#)', target):
                continue
            path = target.split('#')[0]
            if not path:
                continue
            if not (md.parent / path).resolve().exists():
                (missing_images if bang else missing_links).append(f'{md.relative_to(ROOT)}:{n}  {target}')

if missing_images:
    print('MISSING IMAGES (add these files):')
    print('\n'.join('  ' + m for m in missing_images))
if missing_links:
    print('BROKEN LINKS:')
    print('\n'.join('  ' + m for m in missing_links))
if not (missing_images or missing_links):
    print('All relative links and images resolve.')
sys.exit(1 if (missing_images or missing_links) else 0)
