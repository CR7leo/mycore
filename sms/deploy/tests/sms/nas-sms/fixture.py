"""Render 46088-only inputs into an isolated test directory."""
import argparse
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("kind", choices=["core","ims"])
parser.add_argument("source", type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("--ims-preferred-b", action="store_true", help="Use with ims_peer.py to test pre-submit fallback")
args = parser.parse_args()
text = args.source.read_text()
if args.kind == "core":
    text = (text.replace("mongodb://localhost/open5gs","mongodb://127.0.0.1/nas_sms_test")
            .replace("mcc: 999","mcc: 460").replace("mnc: 70","mnc: 88")
            .replace("  parameter:\n","  parameter:\n    sms_over_nas: true\n",1))
else:
    text = (text.replace("12025550101","8619200000001").replace("12025550102","8619200000002")
            .replace("099.mcc460","088.mcc460").replace("country_code = '1'","country_code = '86'")
            .replace("    subscribers = {", """    track_sms_registration = true,
    nas_sms = {
        ['sip:8619200000001@ims.mnc088.mcc460.3gppnetwork.org'] = '+8619200000001',
        ['sip:8619200000002@ims.mnc088.mcc460.3gppnetwork.org'] = '+8619200000002',
    },
    subscribers = {
        ['+8619200000003'] = {'sip:8619200000003@ims.mnc088.mcc460.3gppnetwork.org'},"""))
    if args.ims_preferred_b:
        text = text.replace("        ['sip:8619200000002@ims.mnc088.mcc460.3gppnetwork.org'] = '+8619200000002',", "")
args.output.write_text(text)
