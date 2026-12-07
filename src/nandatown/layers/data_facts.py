"""Data facts layer: signed evidence records.

The evidence rule: one record holds one fact, from one observer, about
one subject, at one time. The observer signs the record, and a subject
can never write its own record about itself.
"""

from __future__ import annotations

from typing import Any

from . import register
from ..records import canonical_json, fingerprint


class EvidenceError(Exception):
    pass


@register("data_facts", "evidence.v1")
class EvidenceRecords:
    """Attributed, signed, single-fact receipts."""

    def __init__(self, engine):
        self.engine = engine
        self.records: list[dict[str, Any]] = []
        self._seq = 0

    def attest(self, observer: str, subject: str, claim: str,
               value: Any) -> str:
        if observer == subject:
            raise EvidenceError("a subject cannot write its own record")
        self._seq += 1
        record_id = f"fact-{self._seq}"
        payload = {"record_id": record_id, "observer": observer,
                   "subject": subject, "claim": claim, "value": value,
                   "at": self.engine.now}
        auth = self.engine.layers["auth"]
        signature = auth.sign_as(observer, payload)
        record = dict(payload, signature=signature,
                      content_fingerprint=fingerprint(payload))
        self.records.append(record)
        self.engine.emit(observer, "receipt_attested", subject,
                         {"record_id": record_id, "claim": claim,
                          "value": value})
        return record_id

    def about(self, subject: str) -> list[dict[str, Any]]:
        return [r for r in self.records if r["subject"] == subject]

    def claim_status(self, subject: str, claim: str) -> dict[str, Any]:
        """What this layer holds to be true about one claim.

        evidence.v1 weighs no observer above another: the most recent
        record about the claim is the fact, whoever filed it. A declared
        evidence_policy is not enforced here, and the status says so.
        """
        records = [r for r in self.records
                   if r["subject"] == subject and r["claim"] == claim]
        status: dict[str, Any] = {
            "subject": subject, "claim": claim,
            "rule": "latest single record", "policy_enforced": False,
            "status": "insufficient", "value": None,
            "support": [], "dissent": [], "ignored": [],
        }
        if not records:
            return status
        latest = max(records, key=lambda r: (r["at"], self._order(r)))
        held = canonical_json(latest["value"])
        status.update(status="agreed", value=latest["value"],
                      support=[latest["record_id"]])
        status["dissent"] = [r["record_id"] for r in records
                             if canonical_json(r["value"]) != held]
        return status

    def _order(self, record: dict[str, Any]) -> int:
        return self.records.index(record)
