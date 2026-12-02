import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from smsc_contract.scenarios import run
from smsc_contract.wire import asset, certificate_files, Contract, fixture, GATEWAYS


def main():
    parser = argparse.ArgumentParser(description="Exercise the SMSC v1 wire contract with test peers")
    parser.add_argument("--sender", choices=sorted(GATEWAYS))
    parser.add_argument("--target", choices=sorted(GATEWAYS))
    args = parser.parse_args()
    spec, vectors = Contract(), json.loads(asset("vectors.json"))
    with TemporaryDirectory(prefix="smsc-contract-") as temp:
        root = Path(temp)
        certificate_files(root)
        with fixture(root, spec, vectors, "smsf-88") as (_, peers):
            for example in json.loads(asset("examples.json")):
                result = peers[example["gateway"]].post(example["operation"], example["request"])
                if result != example["response"]:
                    raise AssertionError(example["operation"] + " example response differs")
        print("PASS five published request/response examples")
        for sender in [args.sender] if args.sender else sorted(GATEWAYS):
            for target in [args.target] if args.target else sorted(GATEWAYS):
                run(root, spec, vectors, sender, target)
                print(f"PASS {sender} -> {target} (mTLS /v1, simulated gateways and SMSC)")


if __name__ == "__main__":
    main()
