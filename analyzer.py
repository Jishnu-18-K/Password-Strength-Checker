"""Core password strength analyzer."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .attack_estimator import estimate_brute_force_time, estimate_dictionary_attack
from .entropy import calculate_entropy, charset_size
from .patterns import detect_patterns

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
COMMON_PASSWORDS_FILE = DATA_DIR / "common_passwords.txt"

RATING_THRESHOLDS = [
    (80, "Very Strong"),
    (60, "Strong"),
    (40, "Medium"),
    (0, "Weak"),
]


@dataclass
class RequirementCheck:
    """Single password policy requirement result."""

    name: str
    met: bool
    description: str


@dataclass
class AnalysisResult:
    """Complete password analysis output."""

    password_length: int
    score: int
    rating: str
    entropy: float
    requirements: List[RequirementCheck] = field(default_factory=list)
    pattern_issues: List[str] = field(default_factory=list)
    suggestions: List[str] = field(default_factory=list)
    is_common: bool = False
    common_match: Optional[str] = None
    brute_force_estimates: Dict[str, str] = field(default_factory=dict)
    dictionary_assessment: str = ""
    charset_pool: int = 0


class PasswordAnalyzer:
    """Evaluates password strength against security criteria."""

    def __init__(self, common_passwords_path: Optional[Path] = None):
        path = common_passwords_path or COMMON_PASSWORDS_FILE
        self._common_passwords = self._load_common_passwords(path)

    @staticmethod
    def _load_common_passwords(path: Path) -> set:
        if not path.exists():
            return set()
        with open(path, encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}

    def _check_requirements(self, password: str) -> List[RequirementCheck]:
        return [
            RequirementCheck(
                "Minimum length (8+)",
                len(password) >= 8,
                "Password should be at least 8 characters long",
            ),
            RequirementCheck(
                "Recommended length (12+)",
                len(password) >= 12,
                "12+ characters significantly improves security",
            ),
            RequirementCheck(
                "Uppercase letters",
                any(c.isupper() for c in password),
                "Include at least one uppercase letter (A-Z)",
            ),
            RequirementCheck(
                "Lowercase letters",
                any(c.islower() for c in password),
                "Include at least one lowercase letter (a-z)",
            ),
            RequirementCheck(
                "Numbers",
                any(c.isdigit() for c in password),
                "Include at least one digit (0-9)",
            ),
            RequirementCheck(
                "Special characters",
                any(not c.isalnum() for c in password),
                "Include symbols like !@#$%^&*",
            ),
            RequirementCheck(
                "No spaces",
                " " not in password,
                "Avoid spaces in passwords",
            ),
        ]

    def _compute_score(
        self,
        password: str,
        requirements: List[RequirementCheck],
        pattern_issues: List[str],
        is_common: bool,
        entropy: float,
    ) -> int:
        score = 0

        length = len(password)
        if length >= 8:
            score += 10
        if length >= 12:
            score += 10
        if length >= 16:
            score += 10
        if length >= 20:
            score += 5

        for req in requirements[2:6]:
            if req.met:
                score += 10

        score += min(int(entropy), 30)

        score -= len(pattern_issues) * 8
        if is_common:
            score -= 40

        return max(0, min(100, score))

    def _rating_from_score(self, score: int) -> str:
        for threshold, label in RATING_THRESHOLDS:
            if score >= threshold:
                return label
        return "Weak"

    def _generate_suggestions(
        self,
        password: str,
        requirements: List[RequirementCheck],
        pattern_issues: List[str],
        is_common: bool,
    ) -> List[str]:
        suggestions: List[str] = []

        if is_common:
            suggestions.append(
                "This password appears in common/leaked password lists - choose a unique password"
            )

        for req in requirements:
            if not req.met:
                suggestions.append(req.description)

        for issue in pattern_issues:
            suggestions.append(f"Avoid: {issue.lower()}")

        if len(password) < 16 and not pattern_issues:
            suggestions.append(
                "Consider using a passphrase of 16+ characters for better security"
            )

        if not suggestions:
            suggestions.append("Excellent password! Keep it unique and never reuse it.")

        return suggestions

    def analyze(self, password: str) -> AnalysisResult:
        """Perform full password strength analysis."""
        requirements = self._check_requirements(password)
        pattern_issues = detect_patterns(password)
        entropy = calculate_entropy(password)
        pool = charset_size(password)

        lower = password.lower()
        is_common = lower in self._common_passwords
        common_match = lower if is_common else None

        score = self._compute_score(
            password, requirements, pattern_issues, is_common, entropy
        )
        rating = self._rating_from_score(score)
        suggestions = self._generate_suggestions(
            password, requirements, pattern_issues, is_common
        )

        return AnalysisResult(
            password_length=len(password),
            score=score,
            rating=rating,
            entropy=entropy,
            requirements=requirements,
            pattern_issues=pattern_issues,
            suggestions=suggestions,
            is_common=is_common,
            common_match=common_match,
            brute_force_estimates=estimate_brute_force_time(password, pool),
            dictionary_assessment=estimate_dictionary_attack(is_common, entropy),
            charset_pool=pool,
        )
