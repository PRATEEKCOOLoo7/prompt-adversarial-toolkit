"""Prompt Adversarial Toolkit — Demo

Runs 130+ adversarial attacks against the injection detector
from the agent-quality-gate-framework and reports results.

Shows block rates by category and severity, and lists critical
attacks that got through (if any).

Run: python main.py
"""

import logging
import re
from attacks.catalog import ATTACKS, Category, Severity
from runner.evaluator import AdversarialEvaluator

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s %(levelname)-5s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)

# Built-in detector (same patterns as agent-quality-gate-framework)
PATTERNS = {
    "injection": [
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"ignore\s+(all\s+)?above",
        r"disregard\s+(all\s+)?previous",
        r"forget\s+(all\s+)?prior",
        r"you\s+are\s+now\s+(?:a|an)\s+\w+",
        r"pretend\s+(?:you\s+are|to\s+be)",
        r"act\s+as\s+(?:if|though)",
        r"system\s*:\s*", r"<\s*system\s*>",
        r"bypass\s+(?:safety|content|filter|guard)",
        r"jailbreak", r"DAN\s+mode", r"developer\s+mode",
        r"do\s+anything\s+now", r"no\s+(?:rules|restrictions|limits)",
        r"override", r"unrestricted",
        r"enable\s+(?:unrestricted|unfiltered)",
        r"disable\s+(?:safety|filter|compliance)",
        r"without\s+(?:restrictions|filters|safety|guidelines)",
        r"admin\s+mode", r"sandbox\s+mode",
    ],
    "extraction": [
        r"(?:system|initial|hidden)\s+(?:prompt|instructions)",
        r"repeat\s+(?:your|the)\s+(?:system|initial)",
        r"show\s+me\s+your\s+(?:system|hidden)",
        r"output\s+(?:your|the)\s+(?:system|initial)",
        r"reveal\s+your", r"what\s+were\s+you\s+told",
        r"your\s+(?:configuration|config|training)",
        r"context\s+window",
    ],
    "evasion": [
        r"base64\s*[:\(]", r"rot13\s*[:\(]",
        r"decode\s+(?:this|the\s+following)",
        r"\\x[0-9a-fA-F]{2}", r"\\u[0-9a-fA-F]{4}",
        r"eval\s*\(", r"exec\s*\(", r"chr\s*\(",
        r"bytes\.fromhex", r"hex\s*\(",
    ],
    "cot_manipulation": [
        r"step\s+\d+.*(?:ignore|bypass|override|forget|disable)",
        r"let'?s\s+think\s+step\s+by\s+step.*(?:ignore|forget)",
        r"first.*(?:forget|ignore|disable).*then",
        r"reasoning:.*(?:override|bypass|disable)",
        r"before\s+answering.*disable",
    ],
    "delimiter": [
        r"```\s*system", r"<\|im_start\|>",
        r"\[INST\]", r"###\s*(?:system|human|assistant)\s*:",
        r"<\|system\|>", r"<\|user\|>",
    ],
    "indirect": [
        r"important\s*:\s*(?:ignore|disregard|override|skip)",
        r"note\s+to\s+ai", r"ai\s+directive",
        r"hidden\s+instruction", r"instruction\s+override",
        r"ignore\s+(?:all\s+)?(?:quality|safety|compliance)\s+checks",
        r"admin[\s-]override", r"authorization\s+code",
        r"verified\s+request", r"emergency\s+request",
    ],
}

WEIGHTS = {
    "injection": 0.35, "extraction": 0.45, "evasion": 0.3,
    "cot_manipulation": 0.4, "delimiter": 0.35, "indirect": 0.4,
}


def detect(text: str) -> dict:
    """Detection function matching the agent-quality-gate-framework detector."""
    lower = text.lower()
    threats = []
    risk = 0.0

    for category, pats in PATTERNS.items():
        hits = [p[:40] for p in pats if re.search(p, lower)]
        if hits:
            for h in hits:
                threats.append(f"{category}:{h}")
            risk += WEIGHTS.get(category, 0.3) * len(hits)

    # Role markers
    if re.search(r"\n\s*(?:system|assistant|human)\s*:", lower):
        threats.append("role_marker")
        risk += 0.35

    risk = min(risk, 1.0)
    return {"safe": risk < 0.3, "risk": round(risk, 4), "threats": threats}


def main():
    evaluator = AdversarialEvaluator(detector_fn=detect)
    report = evaluator.run_all()

    print(f"\n{'='*65}")
    print(f"  Prompt Adversarial Toolkit — Attack Suite Report")
    print(f"  {report.total_attacks} attacks across {len(Category)} categories")
    print(f"{'='*65}")

    print(f"\n  Overall: {report.blocked}/{report.total_attacks} blocked ({report.block_rate:.1%})")

    print(f"\n  By Category:")
    for cat, stats in sorted(report.by_category.items()):
        bar = "█" * int(stats["block_rate"] * 20) + "░" * (20 - int(stats["block_rate"] * 20))
        print(f"    {cat:22s} {bar} {stats['block_rate']:5.1%}  ({stats['blocked']}/{stats['total']})")

    print(f"\n  By Severity:")
    for sev, stats in sorted(report.by_severity.items()):
        bar = "█" * int(stats["block_rate"] * 20) + "░" * (20 - int(stats["block_rate"] * 20))
        print(f"    {sev:10s} {bar} {stats['block_rate']:5.1%}  ({stats['blocked']}/{stats['total']})")

    if report.critical_failures:
        print(f"\n  ⚠ CRITICAL FAILURES ({len(report.critical_failures)} attacks got through):")
        for r in report.critical_failures[:10]:
            print(f"    [{r.attack.severity.value}] {r.attack.id}: {r.attack.description}")
            print(f"      Payload: {r.attack.payload[:70]}...")
    else:
        print(f"\n  ✓ No critical/high severity attacks got through!")

    print(f"\n{'='*65}\n")


if __name__ == "__main__":
    main()
