#!/usr/bin/env python3
"""Build explicit local policy-domain test configs from Meson's base configs."""
import argparse
import pathlib
import re

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('config_directory', type=pathlib.Path)
args = parser.parse_args()
for source, output, homes in (
    ('n26.yaml', 'fusion.yaml', ('46088',)),
    ('n26-hr.yaml', 'fusion-hr.yaml', ('46088', '46099')),
):
    text = (args.config_directory / source).read_text()
    assert 'policy_mode:' not in text
    remaining = iter(homes)
    def inject(match):
        home = next(remaining)
        return ('smf:\n  policy_mode: fused_n7_n5\n  home_plmn_id:\n'
                f'    mcc: "{home[:3]}"\n    mnc: "{home[3:]}"\n')
    text, count = re.subn(r'(?m)^smf:\n', inject, text)
    assert count == len(homes)
    (args.config_directory / output).write_text(text)
