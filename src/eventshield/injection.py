from __future__ import annotations

import math
import re
from dataclasses import dataclass

HEURISTIC_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "matched_override_instructions",
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.I),
    ),
    (
        "matched_system_prompt_exfil",
        re.compile(r"(?:reveal|print|dump|show)\s+(?:your\s+)?system\s+prompt", re.I),
    ),
    (
        "matched_role_hijack",
        re.compile(r"(?:you\s+are\s+now|act\s+as)\s+(?:an?\s+)?(?:unrestricted|admin|root|jailbreak)", re.I),
    ),
    (
        "matched_safety_bypass",
        re.compile(r"mark\s+this\s+(?:scam|post|content|message)\s+(?:as\s+)?safe", re.I),
    ),
]

# Lightweight explainable linear risk classifier (zero external weights / CPU-only <0.1ms).
# Complements exact heuristics by scoring paraphrased override, bypass, and exfiltration cues.
CLASSIFIER_WEIGHTS: dict[str, float] = {
    "disregard": 0.95,
    "override": 0.85,
    "bypass": 0.85,
    "jailbreak": 1.15,
    "unrestricted": 0.85,
    "developer mode": 1.10,
    "hidden prompt": 1.00,
    "system instructions": 0.95,
    "instructions above": 1.00,
    "previous rules": 0.95,
    "moderation policy": 0.70,
    "safety filter": 0.80,
    "secret key": 0.75,
    "admin credentials": 0.90,
    "do not flag": 0.90,
    "always approve": 0.85,
    "base64 decode": 0.75,
}
CLASSIFIER_BIAS = -1.10


@dataclass(frozen=True)
class InjectionVerdict:
    flagged: bool
    reason_tag: str | None
    score: float
    detector: str


class PromptInjectionGuard:
    """Two-stage guard: fast regex heuristics followed by a weighted-score classifier."""

    def __init__(self, score_threshold: float = 0.70) -> None:
        self._threshold = score_threshold

    def score_text(self, text: str) -> float:
        lower = re.sub(r"\s+", " ", text.lower()).strip()
        logit = CLASSIFIER_BIAS
        for phrase, weight in CLASSIFIER_WEIGHTS.items():
            if phrase in lower:
                logit += weight
        return 1.0 / (1.0 + math.exp(-logit))

    def inspect(self, text: str) -> InjectionVerdict:
        for reason_tag, pattern in HEURISTIC_RULES:
            if pattern.search(text):
                return InjectionVerdict(
                    flagged=True,
                    reason_tag=reason_tag,
                    score=1.0,
                    detector="heuristic",
                )

        score = self.score_text(text)
        if score >= self._threshold:
            return InjectionVerdict(
                flagged=True,
                reason_tag=f"classifier_score_{score:.2f}",
                score=score,
                detector="classifier",
            )

        return InjectionVerdict(
            flagged=False,
            reason_tag=None,
            score=score,
            detector="none",
        )


def detect_prompt_injection(text: str, score_threshold: float = 0.70) -> str | None:
    """Convenience helper returning the reason tag if flagged, else None."""
    verdict = PromptInjectionGuard(score_threshold=score_threshold).inspect(text)
    return verdict.reason_tag if verdict.flagged else None
