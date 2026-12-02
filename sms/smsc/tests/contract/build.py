"""Build the contract runner as a standalone Python zip application."""
from pathlib import Path
import argparse
from zipfile import ZIP_DEFLATED, ZipFile

parser = argparse.ArgumentParser()
parser.add_argument("output", type=Path)
args = parser.parse_args()
suite = Path(__file__).resolve().parent
contract = suite.parents[1] / "contract"
with ZipFile(args.output, "w", compression=ZIP_DEFLATED) as archive:
    for path in [suite / "__main__.py", *sorted((suite / "smsc_contract").glob("*.py"))]:
        archive.write(path, path.relative_to(suite))
    for name in ("openapi.yaml", "examples.json", "vectors.json"):
        archive.write(contract / name, f"smsc_contract/data/{name}")
