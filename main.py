#!/usr/bin/env python3
"""Password Strength Checker — entry point."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.analyzer import PasswordAnalyzer
from src.generator import generate_passphrase, generate_password
from src.report import generate_text_report, save_report


def run_cli(password: str, save: bool = False) -> None:
    """Run analysis in CLI mode."""
    analyzer = PasswordAnalyzer()
    result = analyzer.analyze(password)
    print(generate_text_report(result))  
    if save:
        path = save_report(result)
        print(f"\nReport saved to: {path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Password Strength Checker — evaluate and improve password security",
    )
    parser.add_argument(
        "--cli",
        metavar="PASSWORD",
        help="Analyze a password in the terminal (avoid on shared systems)",
    )
    parser.add_argument(
        "--generate",
        action="store_true",
        help="Generate a random secure password",
    )
    parser.add_argument(
        "--passphrase",
        action="store_true",
        help="Generate a memorable passphrase",
    )
    parser.add_argument(
        "--length",
        type=int,
        default=16,
        help="Password length for generation (default: 16)",
    )
    parser.add_argument(
        "--save-report",
        action="store_true",
        help="Save analysis report to file (CLI mode)",
    )

    args = parser.parse_args()

    if args.generate:
        print(generate_password(length=args.length))
    elif args.passphrase:
        print(generate_passphrase())
    elif args.cli:
        run_cli(args.cli, save=args.save_report)
    else:
        from src.gui import run_gui
        run_gui()


if __name__ == "__main__":
    main()
