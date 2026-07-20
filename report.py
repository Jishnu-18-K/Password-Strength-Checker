"""Password analysis report generation."""

from datetime import datetime
from pathlib import Path
from typing import Optional

from .analyzer import AnalysisResult

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"


def generate_text_report(result: AnalysisResult, mask_password: bool = True) -> str:
    """Generate a detailed text report from analysis results."""
    lines = [
        "=" * 60,
        "       PASSWORD STRENGTH ANALYSIS REPORT",
        "=" * 60,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "--- SUMMARY ---",
        f"  Security Rating : {result.rating}",
        f"  Score           : {result.score}/100",
        f"  Entropy         : {result.entropy} bits",
        f"  Length          : {result.password_length} characters",
        f"  Character Pool  : {result.charset_pool} possible characters",
        "",
    ]

    if result.is_common:
        lines.extend([
            "--- WARNING ---",
            "  Password found in common/leaked password database!",
            "",
        ])

    lines.append("--- REQUIREMENTS ---")
    for req in result.requirements:
        status = "[PASS]" if req.met else "[FAIL]"
        lines.append(f"  {status} {req.name}")

    if result.pattern_issues:
        lines.extend(["", "--- PATTERN ISSUES ---"])
        for issue in result.pattern_issues:
            lines.append(f"  - {issue}")

    lines.extend(["", "--- BRUTE-FORCE ESTIMATES (avg. time to crack) ---"])
    labels = {
        "online_throttled": "Online (throttled, 100/sec)",
        "online_unthrottled": "Online (unthrottled, 1K/sec)",
        "offline_fast_hash": "Offline (fast hash, 1B/sec)",
        "offline_slow_hash": "Offline (slow hash, 10K/sec)",
        "offline_bcrypt": "Offline (bcrypt, 10K/sec)",
    }
    for key, label in labels.items():
        lines.append(f"  {label}: {result.brute_force_estimates.get(key, 'N/A')}")

    lines.extend([
        "",
        "--- DICTIONARY ATTACK ---",
        f"  {result.dictionary_assessment}",
        "",
        "--- RECOMMENDATIONS ---",
    ])
    for i, suggestion in enumerate(result.suggestions, 1):
        lines.append(f"  {i}. {suggestion}")

    lines.extend(["", "=" * 60])
    return "\n".join(lines)


def save_report(
    result: AnalysisResult,
    output_path: Optional[Path] = None,
) -> Path:
    """Save analysis report to a file."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = REPORTS_DIR / f"password_report_{timestamp}.txt"

    report = generate_text_report(result)
    output_path.write_text(report, encoding="utf-8")
    return output_path
