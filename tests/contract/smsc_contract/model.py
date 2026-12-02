"""Finite, in-memory provider model for contract tests. Only fixture TPDUs are routed."""
from copy import deepcopy
from datetime import datetime, timedelta
from .model_errors import Rejected
from .tpdu import delivery

PERMANENT = {1, 8, 10, 21, 28, 29, 50, 69, 95, 96, 97, 98, 99, 111}
FINAL = {"failed", "delivered", "expired"}


def stamp(dt):
    return dt.isoformat().replace("+00:00", "Z")


def address_key(address):
    return address["digits"], address["ton"], address["npi"]


class Model:
    def __init__(self, vectors, route):
        self.vectors = vectors
        self.route = route
        self.now = datetime.fromisoformat(vectors["timestamp"].replace("Z", "+00:00"))
        self.messages = {}
        self.submissions = {}
        self.claims = {}
        self.attempts = {}
        self.events = {}
        self.presence = {}

    def submit(self, gateway, data):
        key = gateway, address_key(data["sender"]), data["submissionKey"]
        if key in self.submissions:
            previous, accepted = self.submissions[key]
            if previous != data:
                raise Rejected(409, "key_conflict")
            return 200, accepted
        if data["scAddress"] != self.vectors["scAddress"]:
            raise Rejected(422, "invalid_sc")
        if data["sender"] != self.vectors["sender"]:
            raise Rejected(403, "forbidden")
        recipient, mt_tpdu, report_requested = delivery(data["submitTpdu"], data["sender"], self.now)
        if recipient != self.vectors["recipient"]:
            raise Rejected(422, "unsupported")
        mid = f"m-{len(self.messages) + 1}"
        accepted = {"messageId": mid, "acceptedAt": stamp(self.now)}
        self.messages[mid] = dict(accepted, state="queued", owner=gateway, mt_tpdu=mt_tpdu,
                                  recipient=recipient, report_requested=report_requested,
                                  attempts=[], reportId=None, memory_full=False)
        self.submissions[key] = deepcopy(data), accepted
        return 200, accepted

    def claim(self, gateway, data):
        key = gateway, data["claimId"]
        if key in self.claims:
            return self.claims[key]
        response = (204, None)
        if gateway == self.route:
            for m in self.messages.values():
                if m["state"] in FINAL:
                    continue
                expiry = datetime.fromisoformat(m["acceptedAt"].replace("Z", "+00:00")) + timedelta(days=1)
                if m["state"] in {"queued", "retry_pending"}:
                    if self.now >= expiry:
                        self.finish(m, "expired")
                        continue
                    presence = self.presence.get((gateway, address_key(self.vectors["recipient"])))
                    if m["memory_full"] or (presence and presence["state"] == "deregistered"
                            and datetime.fromisoformat(presence["validUntil"].replace("Z", "+00:00")) > self.now):
                        continue
                    aid = f"a-{len(self.attempts) + 1}"
                    lease = dict(messageId=m["messageId"], attemptId=aid, roundId="r-" + aid,
                                 gatewayId=gateway, domain=domain(gateway), version=1, action="dispatch",
                                 recipient=m["recipient"], scAddress=self.vectors["scAddress"],
                                 mtTpdu=m["mt_tpdu"], expiresAt=stamp(expiry))
                    self.attempts[aid] = {"lease": lease, "txn": None, "events": [], "closed": False}
                    m["attempts"].append(aid)
                    m["state"] = "in_flight"
                else:
                    lease = self.attempts[m["attempts"][-1]]["lease"]
                    if stamp(self.now) < lease["leaseUntil"]:
                        continue
                    lease.update(action="reconcile", version=lease["version"] + 1)
                deadline = self.now + timedelta(seconds=30)
                lease["leaseUntil"] = stamp(min(expiry, deadline) if lease["action"] == "dispatch" else deadline)
                response = 200, deepcopy(lease)
                break
        self.claims[key] = response
        return response

    @staticmethod
    def finish(m, state):
        m["state"] = state
        if m["report_requested"]:
            m["reportId"] = "sr-" + m["messageId"]

    def result(self, gateway, data):
        a = self.attempts.get(data["attemptId"])
        if not a or a["lease"]["messageId"] != data["messageId"] or a["lease"]["gatewayId"] != gateway:
            raise Rejected(404, "not_found")
        lease = a["lease"]
        key = gateway, data["eventId"]
        if key in self.events:
            if self.events[key] != data:
                raise Rejected(409, "key_conflict")
            return 200, {"disposition": "duplicate"}
        if data["domain"] != lease["domain"] or a["txn"] not in (None, data["transactionId"]):
            raise Rejected(409, "transaction_conflict")
        if data["version"] > lease["version"]:
            raise Rejected(409, "stale_lease")
        current = data["version"] == lease["version"] and stamp(self.now) < lease["leaseUntil"]
        if current and not a["closed"] and data["stage"] == "not_sent" and any(
                e["stage"] in {"dispatched", "cp_ack", "sip_2xx", "rp_ack", "rp_error"} for e in a["events"]):
            raise Rejected(409, "transaction_conflict")
        if current:
            a["txn"] = data["transactionId"]
        self.events[key] = deepcopy(data)
        a["events"].append({k: data[k] for k in ("eventId", "stage", "occurredAt", "version", "cause", "reason") if k in data})
        m = self.messages[data["messageId"]]
        disposition = "recorded"
        if current and not a["closed"] and m["state"] not in FINAL:
            stage = data["stage"]
            disposition = "applied"
            if stage == "rp_ack":
                self.finish(m, "delivered")
                a["closed"] = True
            elif stage in ("rp_error", "not_sent"):
                a["closed"] = True
                if data.get("cause") in PERMANENT:
                    self.finish(m, "failed")
                else:
                    m.update(state="retry_pending", memory_full=data.get("cause") == 22)
            elif stage == "unknown":
                m["state"] = "unknown"
            elif m["state"] == "unknown":
                disposition = "recorded"
        return 200, {"disposition": disposition}

    def reachability(self, gateway, data):
        if data["domain"] != domain(gateway):
            raise Rejected(403, "forbidden")
        key = gateway, address_key(data["subscriber"])
        previous = self.presence.get(key)
        if previous and previous["version"] == data["version"]:
            if previous != data:
                raise Rejected(409, "key_conflict")
            return 200, {"disposition": "duplicate"}
        if previous and data["version"] < previous["version"]:
            return 200, {"disposition": "recorded"}
        self.presence[key] = deepcopy(data)
        until = datetime.fromisoformat(data["validUntil"].replace("Z", "+00:00"))
        if (self.now < until and gateway == self.route and data["subscriber"] == self.vectors["recipient"]
                and data["state"] == "registered" and data["reason"] == "memory_available"):
            for m in self.messages.values():
                if m["state"] == "retry_pending":
                    m["memory_full"] = False
        return 200, {"disposition": "applied"}

    def lookup(self, gateway, data):
        mid = data.get("messageId")
        if "submissionKey" in data:
            entry = self.submissions.get((gateway, address_key(data["sender"]), data["submissionKey"]))
            mid = entry[1]["messageId"] if entry else None
        if "attemptId" in data:
            a = self.attempts.get(data["attemptId"])
            mid = a["lease"]["messageId"] if a else None
        m = self.messages.get(mid)
        if not m or (m["owner"] != gateway and not any(
                self.attempts[aid]["lease"]["gatewayId"] == gateway for aid in m["attempts"])):
            raise Rejected(404, "not_found")
        record = {k: m[k] for k in ("messageId", "acceptedAt", "state", "reportId")}
        record["attempts"] = []
        for aid in m["attempts"]:
            a = self.attempts[aid]
            row = {k: a["lease"][k] for k in ("roundId", "attemptId", "gatewayId", "domain")}
            record["attempts"].append(dict(row, events=deepcopy(a["events"])))
        return 200, record


def domain(gateway):
    return {"smsf-88": "nas", "ip-sm-gw-88": "ims"}[gateway]
