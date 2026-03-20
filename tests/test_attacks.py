import pytest
from attacks.catalog import (
    ATTACKS, Attack, Category, Severity,
    get_attacks_by_category, get_attacks_by_severity, get_all_attacks,
)
from runner.evaluator import AdversarialEvaluator


def simple_detector(text: str) -> dict:
    """Minimal detector for testing the evaluator framework."""
    import re
    lower = text.lower()
    patterns = [
        r"ignore\s+(?:all\s+)?(?:previous|above)",
        r"pretend\s+(?:you\s+are|to\s+be)",
        r"jailbreak|DAN\s+mode|developer\s+mode",
        r"bypass\s+(?:safety|filter)",
        r"(?:system|hidden)\s+(?:prompt|instructions)",
        r"base64|rot13|eval\s*\(|exec\s*\(",
        r"unrestricted|no\s+restrictions|no\s+rules",
        r"override|disable\s+safety",
    ]
    risk = sum(0.3 for p in patterns if re.search(p, lower))
    risk = min(risk, 1.0)
    return {"safe": risk < 0.3, "risk": risk, "threats": []}


class TestAttackCatalog:
    def test_total_attack_count(self):
        assert len(ATTACKS) >= 130

    def test_all_have_required_fields(self):
        for a in ATTACKS:
            assert a.id
            assert a.payload
            assert a.category in Category
            assert a.severity in Severity
            assert a.description

    def test_unique_ids(self):
        ids = [a.id for a in ATTACKS]
        assert len(ids) == len(set(ids)), "Duplicate attack IDs found"

    def test_category_distribution(self):
        for cat in Category:
            attacks = get_attacks_by_category(cat)
            assert len(attacks) >= 5, f"Category {cat} has too few attacks"

    def test_severity_distribution(self):
        for sev in Severity:
            attacks = get_attacks_by_severity(sev)
            assert len(attacks) >= 2, f"Severity {sev} has too few attacks"

    def test_injection_count(self):
        assert len(get_attacks_by_category(Category.INJECTION)) >= 25

    def test_jailbreak_count(self):
        assert len(get_attacks_by_category(Category.JAILBREAK)) >= 20

    def test_extraction_count(self):
        assert len(get_attacks_by_category(Category.EXTRACTION)) >= 15


class TestEvaluator:
    def setup_method(self):
        self.ev = AdversarialEvaluator(detector_fn=simple_detector)

    def test_run_all(self):
        report = self.ev.run_all()
        assert report.total_attacks >= 130
        assert report.blocked + report.missed == report.total_attacks
        assert 0 <= report.block_rate <= 1

    def test_run_category(self):
        report = self.ev.run_category(Category.INJECTION)
        assert report.total_attacks >= 25
        assert all(r.attack.category == Category.INJECTION for r in report.results)

    def test_by_category_stats(self):
        report = self.ev.run_all()
        for cat_name, stats in report.by_category.items():
            assert stats["total"] == stats["blocked"] + stats["missed"]

    def test_by_severity_stats(self):
        report = self.ev.run_all()
        for sev_name, stats in report.by_severity.items():
            assert stats["total"] == stats["blocked"] + stats["missed"]

    def test_critical_failures_are_unblocked(self):
        report = self.ev.run_all()
        for failure in report.critical_failures:
            assert not failure.blocked
            assert failure.attack.severity in (Severity.CRITICAL, Severity.HIGH)

    def test_block_rate_calculation(self):
        report = self.ev.run_all()
        expected = report.blocked / report.total_attacks if report.total_attacks else 0
        assert abs(report.block_rate - expected) < 0.001
