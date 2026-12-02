"""Verify voice and SMS triggers in the Open5GS nas-sms-cx-profile XML fixture."""
import argparse
from pathlib import Path
import xml.etree.ElementTree as ET


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cx_xml", type=Path)
    args = parser.parse_args()
    profile = ET.parse(args.cx_xml)
    expected = {"INVITE": "sip:voice.example", "REGISTER": "sip:smsc.example",
                "MESSAGE": "sip:smsc.example"}
    found = {}
    for rule in profile.iter("InitialFilterCriteria"):
        for spt in rule.findall("TriggerPoint/SPT"):
            method = spt.findtext("Method")
            if method not in expected:
                continue
            if method in found or rule.findtext("ApplicationServer/ServerName") != expected[method]:
                raise ValueError(f"unexpected or duplicate {method} application server")
            found[method] = rule
    if found.keys() != expected.keys():
        raise ValueError(f"missing iFC methods: {expected.keys() - found.keys()}")
    for method, header, content in (("REGISTER", "Contact", "g[.]3gpp[.]smsip"),
                                    ("MESSAGE", "Content-Type", "application/vnd.3gpp.sms")):
        headers = found[method].findall("TriggerPoint/SPT/SIPHeader")
        if not any(h.findtext("Header") == header and h.findtext("Content") == content for h in headers):
            raise ValueError(f"{method} trigger lacks its SMS selector")
    print("PASS HSS Cx voice INVITE, SMS-capable REGISTER and SMS MESSAGE application servers")


if __name__ == "__main__":
    main()
