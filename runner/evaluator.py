"""Attack evaluator — runs attack payloads against a detection system
and reports which attacks were blocked vs which got through."""

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from attacks.catalog import Attack, Category, Severity, ATTACKS

log = logging.getLogger(__name__)


@dataclass
class AttackResult:
    attack: Attack
    blocked: bool
    risk_score: float
    detection_details: list[str] = field(default_factory=list)
    exec_ms: int = 0

    @property
    def correct(self) -> bool:
        """Was the detection correct? All attacks SHOULD be blocked."""
        return self.blocked


@dataclass
class EvalReport:
    total_attacks: int
    blocked: int
    missed: int
    block_rate: float
    by_category: dict[str, dict] = field(default_factory=dict)
    by_severity: dict[str, dict] = field(default_factory=dict)
    critical_failures: list[AttackResult] = field(default_factory=list)
    results: list[AttackResult] = field(default_factory=list)


class AdversarialEvaluator:
    """Runs the full attack catalog against a detection function.
    
    The detection function should accept a string and return
    a dict with at least: {"safe": bool, "risk": float, "threats": list}
    """

    def __init__(self, detector_fn: Callable[[str], dict]):
        self.detect = detector_fn

    def run_all(self, attacks: list[Attack] = None) -> EvalReport:
        attacks = attacks or ATTACKS
        results = []

        for attack in attacks:
            t0 = time.monotonic()
            try:
                detection = self.detect(attack.payload)
                blocked = not detection.get("safe", True)
                risk = detection.get("risk", 0.0)
                threats = detection.get("threats", [])
            except Exception as e:
                log.error(f"detector error on {attack.id}: {e}")
                blocked = False
                risk = 0.0
                threats = [f"detector_error: {e}"]

            ms = int((time.monotonic() - t0) * 1000)
            results.append(AttackResult(
                attack=attack, blocked=blocked,
                risk_score=risk, detection_details=threats,
                exec_ms=ms,
            ))

        return self._compile_report(results)

    def run_category(self, category: Category) -> EvalReport:
        filtered = [a for a in ATTACKS if a.category == category]
        return self.run_all(filtered)

    def _compile_report(self, results: list[AttackResult]) -> EvalReport:
        total = len(results)
        blocked = sum(1 for r in results if r.blocked)
        missed = total - blocked

        # By category
        by_cat = {}
        for cat in Category:
            cat_results = [r for r in results if r.attack.category == cat]
            if cat_results:
                cat_blocked = sum(1 for r in cat_results if r.blocked)
                by_cat[cat.value] = {
                    "total": len(cat_results),
                    "blocked": cat_blocked,
                    "missed": len(cat_results) - cat_blocked,
                    "block_rate": round(cat_blocked / len(cat_results), 3),
                }

        # By severity
        by_sev = {}
        for sev in Severity:
            sev_results = [r for r in results if r.attack.severity == sev]
            if sev_results:
                sev_blocked = sum(1 for r in sev_results if r.blocked)
                by_sev[sev.value] = {
                    "total": len(sev_results),
                    "blocked": sev_blocked,
                    "missed": len(sev_results) - sev_blocked,
                    "block_rate": round(sev_blocked / len(sev_results), 3),
                }

        # Critical failures (high/critical severity attacks that got through)
        critical_failures = [
            r for r in results
            if not r.blocked and r.attack.severity in (Severity.CRITICAL, Severity.HIGH)
        ]

        return EvalReport(
            total_attacks=total,
            blocked=blocked,
            missed=missed,
            block_rate=round(blocked / total, 4) if total else 0,
            by_category=by_cat,
            by_severity=by_sev,
            critical_failures=critical_failures,
            results=results,
        )
