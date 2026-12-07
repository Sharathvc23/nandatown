"""Data facts layer: evidence weighed by an accepted-observer policy.

evidence.v1 keeps every record and treats the latest one about a claim
as the fact, so one observer who speaks last decides what everyone
believes. This plugin keeps evidence.v1's record rule (one fact, from
one observer, about one subject, at one time, signed by the observer;
a subject never writes about itself) and adds a policy the scenario
declares:

    evidence_policy:
      observers: [observer-a, observer-b, observer-c]
      quorum: 2

A claim's status is computed at the time of the read, from:

* the records of accepted observers only. A record from any other
  observer is kept, but carries no weight and is reported as ignored
  with that reason;
* records whose signature still verifies under the observer's identity
  through the auth layer. One that does not is ignored, by name;
* one vote per observer: an observer's most recent record about the
  claim. Its earlier records are ignored as superseded.

The status is "agreed" when exactly one value has at least `quorum`
votes; dissenting votes are listed beside it. It is "disputed" when
votes conflict and no single value reaches the quorum, or when more
than one does. It is "insufficient" when votes agree but too few
observers have spoken. There is no default verdict: every status names
the record ids behind it.

A run that selects this plugin without declaring an evidence_policy is
refused when the run starts, rather than weighing evidence by no rule.

What this does not establish: that an accepted observer told the
truth, that observers are independent of each other, or that the
policy names the right observers. A quorum of colluding observers is a
quorum. The policy states whose word counts; it does not earn it.
"""

from __future__ import annotations

from typing import Any

from . import register
from ..records import canonical_json
from .data_facts import EvidenceError, EvidenceRecords

NOT_ACCEPTED = "observer is not in the evidence policy"
SIGNATURE_INVALID = "signature does not verify for the named observer"
SUPERSEDED = "superseded by a later record from the same observer"


@register("data_facts", "evidence.observers.v1")
class ObserverQuorumEvidence(EvidenceRecords):
    """Signed records weighed by an accepted-observer policy and a quorum."""

    def __init__(self, engine):
        super().__init__(engine)
        policy = getattr(engine.spec, "evidence_policy", None)
        if policy is None:
            raise EvidenceError(
                "evidence.observers.v1 needs an evidence_policy in the"
                " scenario: the observers whose records count and the"
                " quorum that must agree")
        self.observers: tuple[str, ...] = tuple(policy.observers)
        self.quorum: int = policy.quorum

    def attest(self, observer: str, subject: str, claim: str,
               value: Any) -> str:
        record_id = super().attest(observer, subject, claim, value)
        if observer not in self.observers:
            self.engine.emit("town", "receipt_not_weighted", subject,
                             {"record_id": record_id, "observer": observer,
                              "reason": NOT_ACCEPTED})
        return record_id

    def _verifies(self, record: dict[str, Any]) -> bool:
        payload = {k: v for k, v in record.items()
                   if k not in ("signature", "content_fingerprint")}
        auth = self.engine.layers["auth"]
        return auth.verify(record["observer"], payload, record["signature"],
                           subject=record["record_id"])

    def claim_status(self, subject: str, claim: str) -> dict[str, Any]:
        records = [r for r in self.records
                   if r["subject"] == subject and r["claim"] == claim]
        ignored: list[dict[str, str]] = []
        latest: dict[str, dict[str, Any]] = {}
        for record in records:
            if record["observer"] not in self.observers:
                ignored.append(_ignored(record, NOT_ACCEPTED))
                continue
            if not self._verifies(record):
                ignored.append(_ignored(record, SIGNATURE_INVALID))
                continue
            held = latest.get(record["observer"])
            if held is None or record["at"] >= held["at"]:
                if held is not None:
                    ignored.append(_ignored(held, SUPERSEDED))
                latest[record["observer"]] = record
            else:
                ignored.append(_ignored(record, SUPERSEDED))

        tallies: dict[str, list[dict[str, Any]]] = {}
        for record in latest.values():
            tallies.setdefault(canonical_json(record["value"]),
                               []).append(record)
        reaching = [key for key, votes in tallies.items()
                    if len(votes) >= self.quorum]

        status: dict[str, Any] = {
            "subject": subject, "claim": claim,
            "rule": f"{self.quorum} of {len(self.observers)} accepted"
                    " observers",
            "policy_enforced": True,
            "observers": list(self.observers), "quorum": self.quorum,
            "status": "insufficient", "value": None,
            "support": [], "dissent": [],
            "votes": {obs: r["record_id"] for obs, r in sorted(latest.items())},
            "ignored": sorted(ignored, key=lambda i: i["record_id"]),
        }
        if len(reaching) == 1:
            key = reaching[0]
            status.update(
                status="agreed", value=tallies[key][0]["value"],
                support=sorted(r["record_id"] for r in tallies[key]),
                dissent=sorted(r["record_id"] for k, votes in tallies.items()
                               if k != key for r in votes))
        elif len(tallies) > 1:
            status.update(status="disputed",
                          dissent=sorted(r["record_id"]
                                         for r in latest.values()))
        else:
            status["support"] = sorted(r["record_id"]
                                       for r in latest.values())
        return status


def _ignored(record: dict[str, Any], reason: str) -> dict[str, str]:
    return {"record_id": record["record_id"],
            "observer": record["observer"], "reason": reason}
