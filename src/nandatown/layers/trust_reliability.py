"""Trust layer: reports weighed by each reporter's reviewed reliability.

reputation.v1 counts every receipt. reputation.capped.v1 caps one voice at
one point and gives weight only to an observer that a settled payment has
named. Both weigh who is speaking and never whether what they said held
up, so an attacker who buys standing for a cent per name, and runs as many
names as it likes, buries an honest seller under either rule.

This plugin adds the missing half, after Ye and Steinhardt, "Norm
Enforcement for AI Agents" (arXiv:2607.09766): a reviewer records a finding
about each report's evidentiary standing, and a reporter's weight on every
score it touches is its reliability, estimated from the findings on its own
reports so far, with a penalty that escalates for each report that did not
hold up. A reporter cannot launder a habit of baseless reports with a stream
of grounded ones, and a fresh name starts with little weight until a
settled payment names it.

The formulas, over the records held at the time of the read:

    reliability(observer) = (alpha + upheld)
        / (alpha + beta + upheld + k * rejected * (rejected + 1) / 2)

    score(subject) = sum over distinct observers of
        reliability(observer) * clamp(net(observer, subject), -1, +1)

    upheld   = findings of "substantiated" on that observer's reports
    rejected = findings of "unsubstantiated"; "undetermined" counts nowhere
    net      = goods minus bads that observer reported about subject
    k        = 3
    (alpha, beta) = (2, 1), prior 2/3, once a settled payment has named the
        observer ("registered"); (0.5, 4.5), prior 0.10, otherwise
        ("anonymous"). Tier is evaluated at current state, as in
        reputation.capped.v1, and the moment it changes is recorded.

Every move of a score is attributable to a recorded event: a
reputation_updated when a report is filed, a reputation_reweighted when a
finding or a tier change alters a reporter's weight. A finding is recorded
as report_finding, naming the reviewer, the report, the reporter, the rated
party and the reliability either side of it. The reporter_reliability
validator replays all of it from the trace alone.

What a finding is not: a verdict on the rated party. It says whether the
report was grounded in what the town recorded, and it changes only the
reporter's weight. Reaching any score triggers nothing here. What this
does not establish: that the reviewer was right or independent. A captured
reviewer can burn an honest reporter's weight, which is why every finding
is a signed, attributed event and not a silent adjustment.

Reference implementation of the estimator, with identity tiers and a
review triage queue: sm-abuse-report (sm_abuse_report.reliability).
"""

from __future__ import annotations

from typing import Any

from . import register

FORMULA = "reputation.reliability.v1"
FINDINGS = ("substantiated", "unsubstantiated", "undetermined")
PRIORS = {"anonymous": (0.5, 4.5), "registered": (2.0, 1.0)}
K = 3.0
PLACES = 6


class ReviewError(Exception):
    pass


def clamp(value: int, low: int = -1, high: int = 1) -> int:
    return max(low, min(high, value))


def reliability(upheld: int, rejected: int, tier: str, k: float = K) -> float:
    """The escalating estimator over one reporter's findings."""
    alpha, beta = PRIORS[tier]
    penalty = k * rejected * (rejected + 1) / 2
    return (alpha + upheld) / (alpha + beta + upheld + penalty)


@register("trust", FORMULA)
class ReviewedReliability:
    """Reports weighed by the reporter's reviewed reliability, capped per observer."""

    subscribes_to = ("payment_settled",)

    def __init__(self, engine):
        self.engine = engine
        # observer -> subject -> net goods minus bads, unclamped
        self.net: dict[str, dict[str, int]] = {}
        # observer -> [upheld, rejected]
        self.findings: dict[str, list[int]] = {}
        self.registered: set[str] = set()
        # receipt_id -> the report it names
        self.reports: dict[str, dict[str, Any]] = {}
        self.reviewed: dict[str, str] = {}
        # settled payments seen, oldest first: (from, to, at, event_id)
        self.settled: list[tuple[str, str, float, str]] = []

    # -- the formulas ---------------------------------------------------

    def tier(self, observer: str) -> str:
        return "registered" if observer in self.registered else "anonymous"

    def reliability(self, observer: str) -> float:
        upheld, rejected = self.findings.get(observer, [0, 0])
        return reliability(upheld, rejected, self.tier(observer))

    def score(self, name: str) -> float:
        """Pure over the records held now; reads no events."""
        total = 0.0
        for observer, subjects in self.net.items():
            if name in subjects:
                total += self.reliability(observer) * clamp(subjects[name])
        return round(total, PLACES)

    # -- reports ---------------------------------------------------------

    def update(self, observer: str, subject: str, outcome: str,
               receipt_id: str) -> float:
        before = self.score(subject)
        net = self.net.setdefault(observer, {})
        net[subject] = net.get(subject, 0) + (1 if outcome == "good" else -1)
        after = self.score(subject)
        self.reports[receipt_id] = {
            "receipt_id": receipt_id, "observer": observer,
            "subject": subject, "outcome": outcome, "at": self.engine.now,
        }
        self.engine.emit(observer, "reputation_updated", subject, {
            "outcome": outcome, "delta": round(after - before, PLACES),
            "score": after, "receipt": receipt_id, "formula": FORMULA,
            "reliability": round(self.reliability(observer), PLACES),
            "tier": self.tier(observer),
            "observer_net": clamp(net[subject]),
            "reason": "counted" if after != before else "observer_cap_reached",
        })
        return after

    def pending(self) -> list[dict[str, Any]]:
        """Reports with no finding yet, oldest first."""
        return [dict(r) for rid, r in self.reports.items()
                if rid not in self.reviewed]

    def evidence_for(self, receipt_id: str) -> dict[str, Any]:
        """What the town recorded that bears on one report: mechanical facts
        for a reviewer to weigh, not a judgement. A settled payment between
        the reporter and the party it rated, before the report, is the
        grounding a trade.outcome report can have here."""
        report = self.reports.get(receipt_id)
        if report is None:
            raise ReviewError(f"no report filed under receipt {receipt_id!r}")
        parties = {report["observer"], report["subject"]}
        between = [event_id for frm, to, at, event_id in self.settled
                   if {frm, to} == parties and at <= report["at"]]
        return {
            "report": dict(report),
            "reporter_tier": self.tier(report["observer"]),
            "settled_between_parties": between,
            "finding": self.reviewed.get(receipt_id),
        }

    # -- findings --------------------------------------------------------

    def finding(self, reviewer: str, receipt_id: str, finding: str,
                reason: str) -> float:
        """Record what review found about one report. Changes the reporter's
        reliability and, through it, every score the reporter touched."""
        report = self.reports.get(receipt_id)
        if report is None:
            raise ReviewError(f"no report filed under receipt {receipt_id!r}")
        if finding not in FINDINGS:
            raise ReviewError(f"finding must be one of {FINDINGS}")
        if reviewer in (report["observer"], report["subject"]):
            raise ReviewError("a party to a report cannot review it")
        if receipt_id in self.reviewed:
            raise ReviewError(f"receipt {receipt_id!r} already has a finding")
        observer = report["observer"]
        before = self.reliability(observer)
        counts = self.findings.setdefault(observer, [0, 0])
        if finding == "substantiated":
            counts[0] += 1
        elif finding == "unsubstantiated":
            counts[1] += 1
        self.reviewed[receipt_id] = finding
        after = self.reliability(observer)
        cause = self.engine.emit(reviewer, "report_finding", receipt_id, {
            "reporter": observer, "accused": report["subject"],
            "outcome": report["outcome"], "finding": finding,
            "reason": reason, "formula": FORMULA,
            "reliability_before": round(before, PLACES),
            "reliability_after": round(after, PLACES),
            "upheld": counts[0], "rejected": counts[1],
        })
        if after != before:
            self._reweight(observer, before, after, "finding_recorded", cause)
        return after

    # -- tiers -----------------------------------------------------------

    def on_event(self, event) -> None:
        if event.kind != "payment_settled":
            return
        detail = event.detail if isinstance(event.detail, dict) else {}
        frm, to = detail.get("from"), detail.get("to")
        if isinstance(frm, str) and isinstance(to, str) and frm and to:
            self.settled.append((frm, to, event.at, event.event_id))
        for party in (frm, to):
            if (not isinstance(party, str) or not party
                    or party in self.registered):
                continue
            before = self.reliability(party)
            self.registered.add(party)
            after = self.reliability(party)
            self._reweight(party, before, after, "observer_tier_gained",
                           event.event_id)

    def _reweight(self, observer: str, before: float, after: float,
                  reason: str, cause: str) -> None:
        """One reputation_reweighted per subject the observer has rated,
        carrying the score either side of the weight change."""
        for subject in sorted(self.net.get(observer, {})):
            direction = clamp(self.net[observer][subject])
            score_after = self.score(subject)
            score_before = round(score_after - (after - before) * direction,
                                 PLACES)
            self.engine.emit(observer, "reputation_reweighted", subject, {
                "delta": round(score_after - score_before, PLACES),
                "score": score_after, "score_before": score_before,
                "reliability_before": round(before, PLACES),
                "reliability_after": round(after, PLACES),
                "tier": self.tier(observer), "observer_net": direction,
                "formula": FORMULA, "reason": reason, "cause": cause,
            })
