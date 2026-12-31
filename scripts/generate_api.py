#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Render the authoritative OpenAPI document without a network or dependencies."""
import argparse
import json
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def render(contract, contract_name='openapi.json'):
    info = contract['info']
    title = f"{info['title']} — {info['version']}"
    # reference.js renders the page from the embedded contract; escaping "<" keeps it inside its script element.
    data = json.dumps(contract, separators=(',', ':'), ensure_ascii=False).replace('<', '\\u003c')
    return '\n'.join([
        '<!doctype html><html lang="en"><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f'<title>{escape(title)}</title>',
        '<link rel="stylesheet" href="reference.css">',
        f'<script type="application/json" id="contract" data-file="{escape(contract_name)}">{data}</script>',
        '<script src="reference.js" defer></script>',
        f'<body><div id="app"><noscript>This reference needs JavaScript. '
        f'Read the <a href="{escape(contract_name)}">OpenAPI JSON</a> instead.</noscript></div></body></html>\n'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Fail if committed HTML is stale')
    args = parser.parse_args()
    for source, target in [('openapi.json', 'index.html'), ('local-openapi.json', 'local.html'),
                           ('peer-openapi.json', 'peer.html')]:
        contract = json.loads((ROOT / 'docs/api' / source).read_text())
        output = ROOT / 'docs/api' / target
        rendered = render(contract, source)
        if args.check:
            if not output.exists() or output.read_text() != rendered:
                parser.exit(1, f'{target} is stale: run python3 scripts/generate_api.py\n')
            print(f'{target} is current')
        else:
            output.write_text(rendered)


if __name__ == '__main__':
    main()
