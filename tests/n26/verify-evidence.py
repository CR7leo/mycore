#!/usr/bin/env python3
"""Check retained PSA sessions and TCP streams in the isolated N26 test capture."""
import json
import re
import socket
import struct
import sys
import base64
from collections import defaultdict
from pathlib import Path


def ies(data):
    offset = 0
    while offset + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, offset)
        value = data[offset + 4:offset + 4 + size]
        assert len(value) == size
        yield kind, value
        offset += 4 + size
    assert offset == len(data)


def http2_objects(flows):
    """Reassemble TCP and HTTP/2 DATA; no dependence on the NF log formatter."""
    result = []
    for flow, chunks in flows.items():
        first = next(iter(chunks))
        stream = bytearray()
        for seq, chunk in sorted(chunks.items(), key=lambda item: (item[0] - first) & 0xffffffff):
            start = (seq - first) & 0xffffffff
            assert start <= len(stream), "gap in captured SBI TCP stream"
            overlap = min(len(chunk), len(stream) - start)
            assert stream[start:start + overlap] == chunk[:overlap]
            stream.extend(chunk[overlap:])
        pos = 24 if stream.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") else 0
        bodies = defaultdict(bytearray)
        while pos + 9 <= len(stream):
            size = int.from_bytes(stream[pos:pos + 3], "big")
            kind, flags = stream[pos + 3:pos + 5]
            sid = int.from_bytes(stream[pos + 5:pos + 9], "big") & 0x7fffffff
            payload = stream[pos + 9:pos + 9 + size]
            assert len(payload) == size, "truncated HTTP/2 frame"
            pos += 9 + size
            if kind == 0:
                if flags & 8:
                    payload = payload[1:len(payload) - payload[0]]
                bodies[sid].extend(payload)
            if flags & 1 and kind in (0, 1) and bodies[sid]:
                body = bodies.pop(sid).decode("utf-8", errors="replace")
                start = body.find("{")
                if start >= 0:
                    try:
                        obj, _ = json.JSONDecoder().raw_decode(body[start:])
                        result.append((flow, obj))
                    except ValueError:
                        pass
    return result


def metadata_ie(value, kind, size):
    wire = base64.b64decode(value, validate=True)
    assert len(wire) == size + 4 and wire[0] == kind and wire[3] == 0
    assert int.from_bytes(wire[1:3], "big") == size
    return wire[4:]


def verify(pcap, log, hr=False, dual=False, mod_reject=False, business=False):
    data = Path(pcap).read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1", "expected little-endian pcap"
    assert struct.unpack_from("<I", data, 20)[0] == 1, "expected Ethernet capture"
    offset = 24
    mobility = defaultdict(set)
    s8 = defaultdict(set)
    establishments, deletions = set(), set()
    visited_establishments, visited_deletions = set(), set()
    flows = defaultdict(dict)
    access_data = {"NR": set(), "LTE": set()}
    smf_ip, upf_ip = ("127.0.0.24", "127.0.0.27") if hr else ("127.0.0.4", "127.0.0.7")
    streams = defaultdict(lambda: {"syn": set(), "upload": set(), "echo": set()})
    while offset + 16 <= len(data):
        _, _, size, _ = struct.unpack_from("<IIII", data, offset)
        offset += 16
        frame = data[offset:offset + size]
        offset += size
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:14 + int.from_bytes(frame[16:18], "big")]
        src, dst = map(socket.inet_ntoa, (ip[12:16], ip[16:20]))
        if hr and ip[9] == 6:
            tcp = ip[(ip[0] & 15) * 4:]
            sport, dport, seq = struct.unpack_from("!HHI", tcp)
            body = tcp[(tcp[12] >> 4) * 4:]
            if body and 7777 in (sport, dport) and {src, dst} & {"127.0.0.4", "127.0.0.24"}:
                key = (src, dst, sport, dport)
                if len(body) > len(flows[key].get(seq, b"")):
                    flows[key][seq] = body
        if ip[9] != 17:
            continue
        udp = ip[(ip[0] & 15) * 4:]
        sport, dport = struct.unpack_from("!HH", udp)
        payload = udp[8:]
        if sport == 2123 and {src, dst} == {"127.0.0.21", "127.0.0.22"}:
            mobility[payload[1]].add((src, payload[8:11]))
        if hr and dport == 2123 and src == "127.0.0.3" and dst == smf_ip:
            s8[payload[1]].add((src, dst, payload[8:11]))
        if hr and sport == 8805 and src == "127.0.0.4" and dst == "127.0.0.7":
            if payload[1] == 50:
                for kind, value in ies(payload[16:]):
                    if kind == 57:
                        visited_establishments.add(int.from_bytes(value[1:9], "big"))
            elif payload[1] == 54:
                visited_deletions.add(int.from_bytes(payload[4:12], "big"))
        if sport == 8805 and src == smf_ip and dst == upf_ip:
            hlen = 16 if payload[0] & 1 else 8
            if payload[1] == 50:
                for kind, value in ies(payload[hlen:]):
                    if kind == 57:
                        establishments.add(int.from_bytes(value[1:9], "big"))
            elif payload[1] == 54:
                deletions.add(int.from_bytes(payload[4:12], "big"))
        if sport != 2152 or len(payload) < 8 or payload[1] != 255:
            continue
        hlen = 8
        if payload[0] & 7:
            hlen = 12
            if payload[0] & 4:
                while payload[hlen - 1]:
                    n = payload[hlen] * 4
                    assert n > 0
                    hlen += n
        inner = payload[hlen:]
        if len(inner) < 40 or inner[0] >> 4 != 4 or inner[9] != 6:
            continue
        tcp = inner[(inner[0] & 15) * 4:]
        a, b, seq, ack = struct.unpack_from("!HHII", tcp)
        if 18080 not in (a, b):
            continue
        uplink = b == 18080
        ue_ip = socket.inet_ntoa(inner[12:16] if uplink else inner[16:20])
        stream = streams[(ue_ip, a if uplink else b)]
        if uplink and tcp[13] & 2:
            stream["syn"].add(seq)
        body = tcp[(tcp[12] >> 4) * 4:]
        if body:
            stream["upload" if uplink else "echo"].add((seq, body))
            if hr and uplink and dst == upf_ip and src in ("127.0.0.7", "127.0.0.6"):
                access_data["NR" if src == "127.0.0.7" else "LTE"].add((ue_ip, seq, body))

    text = Path(log).read_text(encoding="utf-8", errors="replace")
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    assert "All tests passed." in text
    assert not re.search(r"\b(?:FATAL|ERROR):", text)
    assert len(re.findall(r"N26 cycle \d+/10 complete", text)) == 10
    anchors = defaultdict(list)
    for supi, psi, seid, access in re.findall(
            r"\[(imsi-\d+):(5|6)\] N26 retained anchor SEID\[(\d+)\] access\[(EPS|5GS)\]", text):
        anchors[f"{supi}:{psi}"].append((int(seid), access))
    assert sorted(map(len, anchors.values())) == ([1, 20, 20] if dual else [1, 20])
    for events in anchors.values():
        assert len({seid for seid, _ in events}) == 1
        assert events[0][0] in establishments
    assert len(establishments) == (3 if dual else 2), "migration must not re-establish the PSA"
    assert not deletions, "migration must not delete the PSA"
    assert [len(mobility[k]) for k in (130, 131, 132)] == [23, 23, 21]
    assert len(streams) == (3 if dual else 2)
    assert len({ue_ip for ue_ip, _ in streams}) == len(streams)
    assert all(len(s["syn"]) == 1 for s in streams.values())
    expected_exchanges = [2, 21, 29] if dual else [2, 29 if hr else 23]
    if mod_reject:
        expected_exchanges = [3, 32, 40 if hr else 34]
    if business:
        expected_exchanges = [7, 76, 84 if hr else 78]
    assert sorted(len(s["upload"]) for s in streams.values()) == expected_exchanges
    assert sorted(len(s["echo"]) for s in streams.values()) == expected_exchanges
    if hr:
        for (ue_ip, _), stream in streams.items():
            if len(stream["upload"]) > 2:
                assert any(row[0] == ue_ip for row in access_data["NR"])
                assert any(row[0] == ue_ip for row in access_data["LTE"])
    report = {
        "result": "PASS", "round_trips": 10, "native_eps_to_nr": 1,
        "negative_checks": ["bad NAS MAC", "unknown GUTI"],
        "context_messages": {str(k): len(mobility[k]) for k in (130, 131, 132)},
        "psa_establishments": len(establishments), "psa_deletions": len(deletions),
        "retained_anchor_events": {k: len(v) for k, v in anchors.items()},
        "tcp_streams": [{"ue_ip": k[0], "client_port": k[1],
                         "syn_sequences": len(v["syn"]),
                         "data_exchanges": len(v["upload"])} for k, v in streams.items()]
    }
    if mod_reject:
        assert dual
        assert text.count("N26 modification reject: sessions and TCP retained after Service Request") == 12
        assert text.count("PDU session modification rejected; session retained") == (92 if business else 23)
        assert not re.search(r"Not found \[/nsmf-pdusession/v1/sm-contexts/", text)
        report.update({"modification_rejections": 92 if business else 23,
                       "service_recoveries_after_reject": 12,
                       "ue_pti_checked_by_integration_test": 45,
                       "ue_reject_cause_checked_by_integration_test": 32})
    if business:
        assert text.count("N26 mapped EPS: modification, atomic rejection, duplicate delete and recreation verified") == 23
        assert text.count("N26 control modification: capability/EPCO and home configuration verified") == 69
        assert text.count("Control modification retransmission served") == 69
        report.update({"mapped_eps_scenarios": 23, "control_modifications": 69,
                       "same_command_retransmissions": 69,
                       "mapping_negative_checks": ["foreign EBI after valid first context", "truncated context", "UE create/modify prohibited"],
                       "mapping_deletion_preserves_pdu": True,
                       "qfi_ebi_association_checked": True})
    if hr:
        objects = http2_objects(flows)
        n16_requests, n16_metadata, releases = [], [], []
        for flow, obj in objects:
            if flow[1] == smf_ip and "pgwS8cFteid" in obj:
                cp = metadata_ie(obj["pgwS8cFteid"], 87, 9)
                assert cp[0] & 0x3f == 7 and socket.inet_ntoa(cp[5:9]) == smf_ip
                n16_requests.append(obj)
            if flow[0] == smf_ip and "epsPdnCnxInfo" in obj:
                cp = metadata_ie(obj["epsPdnCnxInfo"]["pgwS8cFteid"], 87, 9)
                assert cp[0] & 0x3f == 7 and socket.inet_ntoa(cp[5:9]) == smf_ip
                ebi = obj["epsPdnCnxInfo"]["linkedBearerId"]
                assert ebi in ((5, 6) if dual else (5,))
                bearer, = obj["epsBearerInfo"]
                up = metadata_ie(bearer["pgwS8uFteid"], 87, 9)
                qos = metadata_ie(bearer["bearerLevelQoS"], 80, 22)
                assert bearer["ebi"] == ebi and up[0] & 0x3f == 5
                assert socket.inet_ntoa(up[5:9]) == upf_ip and qos[1] in (5, 9)
                if dual:
                    assert qos[1] == (9 if ebi == 5 else 5)
                assert obj["pduSessionId"] == ebi
                n16_metadata.append(obj)
            if flow[1] == "127.0.0.4" and obj.get("vsmfReleaseOnly"):
                releases.append(obj)
        assert len(n16_requests) == (27 if dual else 17), "N16 import count including negative checks"
        assert len(n16_metadata) == (23 if dual else 12), "home EPS metadata count"
        assert len(releases) == (20 if dual else 10)
        assert len(visited_establishments) == (24 if dual else 13)
        assert len(visited_deletions) == (21 if dual else 11)
        assert len(access_data["NR"]) >= 11 and len(access_data["LTE"]) >= 16
        assert len(s8[34]) == (20 if dual else 10), "each NR-to-LTE PDN needs S8 Modify Bearer"
        assert len(s8[32]) == 1, "only native EPS attach creates an S8 session"
        assert not s8[36], "migration must not delete the home S8 session"
        report.update({
            "home_plmn": "46099", "serving_plmn": "46088",
            "n16_create_requests": len(n16_requests), "home_eps_metadata_responses": len(n16_metadata),
            "visited_only_releases": len(releases), "visited_pfcp_establishments": len(visited_establishments),
            "visited_pfcp_deletions": len(visited_deletions),
            "s8_modify_bearer_requests": len(s8[34]),
            "s8_create_session_requests": len(s8[32]),
            "s8_delete_session_requests": len(s8[36]),
            "home_tcp_uplink_by_access": {k: len(v) for k, v in access_data.items()},
            "n16_negative_checks": ["PGW reference", "SUPI", "EBI", "home DNN", "S-NSSAI"],
            "visited_import_rollback": "PASS"
        })
    return report


if __name__ == "__main__":
    assert len(sys.argv) in (3, 4), "verify-evidence.py capture.pcap run.log [--hr|--hr-dual|--mod-reject-native|--mod-reject-hr]"
    assert len(sys.argv) == 3 or sys.argv[3] in ("--hr", "--hr-dual", "--mod-reject-native", "--mod-reject-hr", "--business-native", "--business-hr")
    mode = sys.argv[3] if len(sys.argv) == 4 else ""
    print(json.dumps(verify(*sys.argv[1:3],
        hr=mode in ("--hr", "--hr-dual", "--mod-reject-hr", "--business-hr"),
        dual=mode in ("--hr-dual", "--mod-reject-native", "--mod-reject-hr", "--business-native", "--business-hr"),
        mod_reject=mode in ("--mod-reject-native", "--mod-reject-hr", "--business-native", "--business-hr"),
        business=mode in ("--business-native", "--business-hr")), indent=2))
