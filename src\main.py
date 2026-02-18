import argparse
import os
import re
import sys
from pathlib import Path

SECRET_PATTERNS = [
    (re.compile(r"\b((?:AKIA|ASIA|ABIA)[A-Z0-9]{16})\b"), "AWS Access Key ID"),
    (re.compile(r"(?<!\w)([a-zA-Z0-9/+=]{40})(?!\w)"), "AWS Secret Access Key"),
    (re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "Google API Key"),
    (re.compile(r"\b(ghp_[a-zA-Z0-9]{36})\b"), "GitHub PAT"),
    (re.compile(r"\b(sk-[a-zA-Z0-9]{48})\b"), "OpenAI API Key"),
    (re.compile(r"\b(xox[baprs]-[0-9a-zA-Z]{10,48})\b"), "Slack Token"),
    (re.compile(r"(?i)(?:password|pwd|pass)\s*[:=]\s*['\"]([^'\"]{4,100})['\"]"), "Password"),
]

def scan_file(filepath: Path, patterns: list) -> list:
    findings = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for lineno, line in enumerate(f, 1):
                for compiled_re, name in patterns:
                    for match in compiled_re.finditer(line):
                        secret = match.group(1)
                        snippet = secret[:30] + "..." if len(secret) > 30 else secret
                        findings.append((name, str(filepath), lineno, snippet))
    except (OSError, IOError):
        pass
    return findings

def scan_path(path: Path, recursive: bool, patterns: list) -> list:
    findings = []
    if path.is_file():
        findings.extend(scan_file(path, patterns))
    elif path.is_dir():
        glob_pattern = "**/*" if recursive else "*"
        for p in path.glob(glob_pattern):
            if p.is_file():
                findings.extend(scan_file(p, patterns))
    return findings

def main():
    parser = argparse.ArgumentParser(
        description="Secret Scanner: Detects potential secrets like API keys in files and directories."
    )
    parser.add_argument(
        "paths", nargs="+", help="File(s) or directory(ies) to scan"
    )
    parser.add_argument(
        "-r", "--recursive", action="store_true",
        help="Recursively scan directories (default: only top-level files)"
    )
    args = parser.parse_args()

    found_any = False
    for path_str in args.paths:
        path = Path(path_str).expanduser()
        if not path.exists():
            print(f"Warning: '{path_str}' does not exist or is not accessible.", file=sys.stderr)
            continue
        findings = scan_path(path, args.recursive, SECRET_PATTERNS)
        for name, filepath, lineno, snippet in findings:
            print(f"🚨 SECRET FOUND: {name}")
            print(f"   File: {filepath}:{lineno}")
            print(f"   Value: {snippet}")
            print()
            found_any = True

    if found_any:
        sys.exit(1)

if __name__ == "__main__":
    main()
