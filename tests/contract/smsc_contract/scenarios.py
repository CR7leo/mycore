"""The same consumer scenarios run against both authenticated gateway profiles."""
from datetime import timedelta
import ssl

from .model import domain, stamp
from .wire import fixture


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run(root, spec, vectors, sender_id, target_id):
    with fixture(root, spec, vectors, target_id) as (model, peers):
        sender, target = peers[sender_id], peers[target_id]
        other = peers["smsf-88" if target_id == "ip-sm-gw-88" else "ip-sm-gw-88"]
        origin = vectors["sender"]
        def submit(key, vector, **changes):
            return dict(dict(submissionKey=key, sender=origin, scAddress=vectors["scAddress"],
                             submitTpdu=vector["submit"]), **changes)

        def lookup(mid):
            return sender.post("lookup", {"messageId": mid})

        def event(assignment, eid, stage, **changes):
            return dict(dict(messageId=assignment["messageId"], attemptId=assignment["attemptId"], eventId=eid,
                             version=assignment["version"], domain=domain(target_id),
                             transactionId="txn-" + assignment["attemptId"], occurredAt=stamp(model.now),
                             stage=stage), **changes)

        base, first, second = vectors["messages"]
        request = submit("mo1", base)
        try:
            peers["anonymous"].post("submissions", request)
        except ssl.SSLCertVerificationError:
            raise
        except (ssl.SSLError, ConnectionResetError):
            pass
        else:
            raise AssertionError("missing client certificate accepted")
        require(sender.post("submissions", request, 403, "46099")["code"] == "forbidden", "home isolation")
        sender.post("submissions", dict(request, submitTpdu="0"), 400)
        sender.post("submissions", dict(request, scAddress=origin), 422)
        accepted = sender.post("submissions", request)
        require(sender.post("submissions", request) == accepted, "lost acceptance response")
        require(sender.post("submissions", submit("mo1", first), 409)["code"] == "key_conflict", "content conflict")
        independent = sender.post("submissions", submit("mo2", base))
        mid = accepted["messageId"]
        require(independent["messageId"] != mid, "identical text with independent key")
        require(sender.post("lookup", {"submissionKey":"mo1", "sender":origin}) == lookup(mid), "lookup by key")
        other.post("claims", {"claimId":"wrong-route"}, 204)
        claim = target.post("claims", {"claimId":"poll1"})
        require(target.post("claims", {"claimId":"poll1"}) == claim, "lost poll response")
        require(claim["messageId"] == mid and claim["mtTpdu"] == base["deliver"], "delivery vector")
        bad = event(claim, "bad", "rp_ack")
        other.post("results", bad, 404)
        target.post("results", dict(bad, version=99), 409)
        target.post("results", dict(bad, messageId="wrong"), 404)
        target.post("results", event(claim, "send", "dispatched"))
        intermediate = "cp_ack" if domain(target_id) == "nas" else "sip_2xx"
        target.post("results", event(claim, "transport", intermediate))
        target.post("results", event(claim, "http", "http_2xx"))
        require(lookup(mid)["state"] == "in_flight", "transport ack cannot complete")
        target.post("results", event(claim, "unsent", "not_sent", reason="restart"), 409)
        target.post("results", event(claim, "lost", "unknown", reason="timeout"))
        require(lookup(mid)["state"] == "unknown", "unknown receipt")
        model.now += timedelta(seconds=31)
        takeover = target.post("claims", {"claimId":"takeover"})
        require(takeover["attemptId"] == claim["attemptId"] and takeover["action"] == "reconcile"
                and takeover["version"] > claim["version"], "expired lease must reconcile")
        ack = event(claim, "late", "rp_ack")
        require(target.post("results", ack)["disposition"] == "recorded", "old executor fenced")
        require(lookup(mid)["state"] == "unknown", "late event preserved the active version")
        target.post("results", event(takeover, "wrong-txn", "rp_ack", transactionId="different"), 409)
        rp_ack = bytes.fromhex(vectors["rp"]["ack"])
        require(rp_ack == bytes((2, vectors["rp"]["reference"])), "matched terminal RP-ACK vector")
        confirmed = event(takeover, "verified", "rp_ack")
        target.post("results", confirmed)
        require(target.post("results", confirmed)["disposition"] == "duplicate", "result replay")
        target.post("results", dict(confirmed, stage="unknown", reason="timeout"), 409)
        target.post("results", event(takeover, "out-of-order", intermediate))
        row = lookup(mid)
        require(row["state"] == "delivered" and row["reportId"] and
                row == target.post("lookup", {"attemptId":claim["attemptId"]}), "stable final report and audit")
        require(len([e for e in row["attempts"][0]["events"] if e["eventId"] == "verified"]) == 1, "duplicate event")

        lease = target.post("claims", {"claimId":"next"})
        require(lease["messageId"] == independent["messageId"], "independent delivery")
        rp = bytes.fromhex(vectors["rp"]["memoryFull"])
        require(rp == bytes((4, vectors["rp"]["reference"], 1, 22)), "old memory-full vector")
        full = event(lease, "full", "rp_error", cause=rp[3])
        target.post("results", full)
        require(lookup(lease["messageId"])["state"] == "retry_pending", "temporary RP error")
        target.post("claims", {"claimId":"blocked"}, 204)
        require(bytes.fromhex(vectors["rp"]["memoryAvailable"]) == bytes((6, 0x88)), "RP-SMMA vector")
        reach = dict(subscriber=vectors["recipient"], domain=domain(target_id), version=3,
                     state="registered", reason="memory_available", validUntil=stamp(model.now + timedelta(minutes=1)))
        other.post("reachability", reach, 403)
        target.post("reachability", dict(reach, version=2, reason="deregistration", state="deregistered"))
        require(target.post("reachability", dict(reach, version=1))["disposition"] == "recorded", "stale reachability")
        target.post("claims", {"claimId":"still-blocked"}, 204)
        target.post("reachability", reach)
        require(target.post("reachability", reach)["disposition"] == "duplicate", "reachability replay")
        target.post("reachability", dict(reach, state="unknown"), 409)
        retry = target.post("claims", {"claimId":"retry"})
        require(retry["messageId"] == lease["messageId"] and retry["roundId"] != lease["roundId"], "memory recovery")
        target.post("results", event(retry, "perm", "rp_error", cause=1))
        require(lookup(retry["messageId"])["state"] == "failed", "permanent RP failure")
        for i, vector in enumerate((first, second), 1):
            message = sender.post("submissions", submit(f"part-{i}", vector))
            part = target.post("claims", {"claimId":f"part-{i}"})
            # The fixture clock was advanced to 00:00:31 for the lease takeover.
            expected_tpdu = vector["deliver"].replace("62211000000000", "62211000001300", 1)
            require(part["messageId"] == message["messageId"] and part["mtTpdu"] == expected_tpdu,
                    "TPDU and UDH for each segment")
            target.post("results", event(part, f"seg-ack-{i}", "rp_ack"))
        target.post("claims", {"claimId":"drained"}, 204)
