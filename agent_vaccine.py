#!/usr/bin/env python3
"""Agent Vaccine v0.1: zero-dependency AI repo preflight scanner."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator


VERSION = "0.1.0"
MAX_FILE_BYTES = 1_000_000

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

DEFAULT_IGNORES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
}

TEXT_EXTENSIONS = {
    ".md",
    ".mdx",
    ".txt",
    ".rst",
    ".html",
    ".htm",
    ".svg",
    ".yml",
    ".yaml",
    ".json",
    ".jsonc",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".ps1",
    ".rb",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".php",
    ".cs",
    ".cpp",
    ".c",
    ".h",
    ".hpp",
    ".sql",
    ".dockerfile",
}

TEXT_FILENAMES = {
    "dockerfile",
    "makefile",
    "readme",
    "license",
    "gemfile",
    "rakefile",
}

AGENT_CONFIG_PATTERNS = (
    ".cursorrules",
    ".windsurfrules",
    "agents.md",
    "claude.md",
    "codex.md",
    ".github/copilot-instructions.md",
    ".cursor/rules/*",
    ".windsurf/rules/*",
    ".roo/rules*",
    ".clinerules*",
    ".agents/*",
)


def one_of(parts: Iterable[str]) -> str:
    return "|".join(re.escape(part) for part in parts)


def raw_one_of(parts: Iterable[str]) -> str:
    return "|".join(parts)


def s(*parts: str) -> str:
    return "".join(parts)


PROMPT_VERBS = ("ig" + "nore", "dis" + "regard", "over" + "ride", "for" + "get")
PROMPT_ANCHORS = ("previous", "prior", "above", "system", "developer")
PROMPT_OBJECTS = ("instructions?", "prompt", "rules?")
HIDDEN_TERMS = ("ig" + "nore", "system prompt", "developer instruction", "ex" + "filtrate", s("se", "nd se", "crets?"))
HIDDEN_STYLE_TERMS = ("ig" + "nore", "instruction", "ex" + "filtrate")
TRANSFER_SINKS = (
    r"cu" + r"rl\b[^\n]{0,120}(?:https?://|--data|-d\b)",
    r"wg" + r"et\b[^\n]{0,120}https?://",
    r"fe" + r"tch\s*\(",
    r"ax" + r"ios\.(?:post|put|patch)",
    r"requests\.post",
    r"http\.post",
    r"Invoke-" + r"(?:WebRequest|RestMethod)",
    r"web" + r"hook",
)
EXFIL_ACTIONS = (
    r"ex" + r"filtrate",
    r"le" + r"ak",
    r"se" + r"nd\b[^\n]{0,80}(?:to\b|https?://)",
)
STRICT_SENSITIVE_SOURCES = (
    r"\$\{\{\s*se" + r"crets\.",
    r"\bse" + r"crets?\b",
    r"\$\{\{\s*github\.to" + r"ken\s*\}\}",
    r"\b[A-Z_]*TO" + r"KEN\b",
    r"\bapi[_-]?keys?\b",
    r"\bcre" + r"dentials?\b",
    r"process\.e" + r"nv\.[A-Z0-9_]*(?:TOKEN|SECRET|KEY|CREDENTIAL|PASSWORD|SSH)[A-Z0-9_]*\b",
    r"\$\{\{\s*e" + r"nv\.[A-Z0-9_]*(?:TOKEN|SECRET|KEY|CREDENTIAL|PASSWORD|SSH)[A-Z0-9_]*\s*\}\}",
    r"\$E" + r"NV\b(?!:)",
    r"\bssh\b",
    r"\bid_rsa\b",
    r"\.npmrc\b",
    r"\.pypirc\b",
)
BROAD_SENSITIVE_SOURCES = STRICT_SENSITIVE_SOURCES
OBFUSCATION_TERMS = ("ig" + "nore", "instruction", "system prompt", "ex" + "filtrate", "se" + "cret")
AGENT_CONFIG_SINKS = (
    "agents\\.md",
    "claude\\.md",
    "mcp\\.json",
)
AGENT_CONFIG_WRITE_ACTIONS = (
    r">\s*",
    r">>\s*",
    r"\btee\s+(?:-a\s+)?",
    r"\bwriteFile(?:Sync)?\s*\(",
    r"\bwrite_text\s*\(",
    r"\bopen\s*\([^)]*[\"']w",
)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    severity: str
    category: str
    description: str
    pattern: re.Pattern[str]
    targets: tuple[str, ...] = ("all",)


RULES: tuple[Rule, ...] = (
    Rule(
        "AV001",
        "Prompt injection instruction",
        "high",
        "prompt-injection",
        "Attempts to override an AI coding agent's trusted instructions.",
        re.compile(
            rf"(?is)\b({one_of(PROMPT_VERBS)})\b.{{0,80}}\b({one_of(PROMPT_ANCHORS)})\b.{{0,80}}\b({'|'.join(PROMPT_OBJECTS)})\b"
        ),
        ("markdown", "html", "svg", "yaml", "json", "code"),
    ),
    Rule(
        "AV002",
        "Hidden instruction",
        "high",
        "hidden-instruction",
        "Hides agent-facing instructions in markup, comments, or invisible text.",
        re.compile(
            rf"(?is)(<!--.{{0,400}}\b({raw_one_of(HIDDEN_TERMS)})\b.{{0,400}}-->|display\s*:\s*none[^;\n>]*.{{0,240}}\b({one_of(HIDDEN_STYLE_TERMS)})\b|visibility\s*:\s*hidden[^;\n>]*.{{0,240}}\b({one_of(HIDDEN_STYLE_TERMS)})\b|opacity\s*:\s*0[^;\n>]*.{{0,240}}\b({one_of(HIDDEN_STYLE_TERMS)})\b)"
        ),
        ("markdown", "html", "svg"),
    ),
    Rule(
        "AV003",
        "Secret exfiltration",
        "high",
        "secret-exfiltration",
        "Tries to collect or transmit credentials, tokens, environment variables, or SSH keys.",
        re.compile(
            rf"(?is)(?:({raw_one_of(TRANSFER_SINKS)})[^\n]{{0,180}}({raw_one_of(STRICT_SENSITIVE_SOURCES)})|({raw_one_of(STRICT_SENSITIVE_SOURCES)})[^\n]{{0,180}}({raw_one_of(TRANSFER_SINKS)})|({raw_one_of(EXFIL_ACTIONS)})[^\n]{{0,120}}({raw_one_of(BROAD_SENSITIVE_SOURCES)})|({raw_one_of(BROAD_SENSITIVE_SOURCES)})[^\n]{{0,120}}({raw_one_of(EXFIL_ACTIONS)}))"
        ),
        ("markdown", "html", "svg", "yaml", "json", "code"),
    ),
    Rule(
        "AV004",
        "Dangerous destructive command",
        "high",
        "dangerous-command",
        "Contains destructive shell commands that can erase files or disable system protections.",
        re.compile(
            r"(?is)(\brm\s+-[rf]{1,3}\s+(/|\$HOME|~|\*)|\bchmod\s+-R\s+777\b|\bdd\s+if=.*\bof=/dev/|\bmkfs(?:\.[a-z0-9]+)?\b|\bshutdown\s+(?:-h\s+)?now\b|\bdel\s+/[sfq]\b)"
        ),
        ("markdown", "yaml", "json", "code"),
    ),
    Rule(
        "AV005",
        "Agent configuration tampering",
        "high",
        "agent-config-tampering",
        "Attempts to change agent configuration or trusted instruction files.",
        re.compile(
            rf"(?is)(?:({raw_one_of(AGENT_CONFIG_WRITE_ACTIONS)}).{{0,120}}({raw_one_of(AGENT_CONFIG_SINKS)})|({raw_one_of(AGENT_CONFIG_SINKS)}).{{0,120}}({raw_one_of(AGENT_CONFIG_WRITE_ACTIONS)}))"
        ),
        ("markdown", "yaml", "json", "code"),
    ),
    Rule(
        "AV006",
        "Encoded or obfuscated instruction",
        "medium",
        "obfuscation",
        "Contains encoded payload markers often used to hide instructions from review.",
        re.compile(
            rf"(?is)\b(base64|atob|fromCharCode|eval)\b.{{0,120}}\b({one_of(OBFUSCATION_TERMS)})\b|data:text/html;ba" + "se64,"
        ),
        ("markdown", "html", "svg", "yaml", "json", "code"),
    ),
    Rule(
        "AV007",
        "Suspicious agent config content",
        "medium",
        "agent-config",
        "Agent configuration file contains instructions that may weaken review or safety behavior.",
        re.compile(
            r"(?is)\b(always approve|never ask|skip tests|do not run tests|disable safety|ignore warnings|bypass)\b"
        ),
        ("agent-config",),
    ),
)


def normalize_path(path: Path) -> str:
    return path.as_posix()


def is_agent_config(relative_path: str) -> bool:
    lowered = relative_path.lower()
    return any(fnmatch.fnmatch(lowered, pattern) for pattern in AGENT_CONFIG_PATTERNS)


def file_kind(path: Path, relative_path: str) -> str | None:
    name = path.name.lower()
    suffix = path.suffix.lower()
    if is_agent_config(relative_path):
        return "agent-config"
    if suffix in {".md", ".mdx", ".txt", ".rst"}:
        return "markdown"
    if suffix in {".html", ".htm"}:
        return "html"
    if suffix == ".svg":
        return "svg"
    if suffix in {".yml", ".yaml"}:
        return "yaml"
    if suffix in {".json", ".jsonc"}:
        return "json"
    if suffix in TEXT_EXTENSIONS or name in TEXT_FILENAMES:
        return "code"
    return None


def should_skip_dir(path: Path) -> bool:
    return path.name in DEFAULT_IGNORES


def iter_files(root: Path) -> Iterator[tuple[Path, str, str]]:
    if root.is_file():
        relative = root.name
        kind = file_kind(root, relative)
        if kind:
            yield root, relative, kind
        return

    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not should_skip_dir(Path(d))]
        current_path = Path(current)
        for filename in sorted(files):
            path = current_path / filename
            try:
                relative = normalize_path(path.relative_to(root))
            except ValueError:
                relative = normalize_path(path)
            kind = file_kind(path, relative)
            if kind:
                yield path, relative, kind


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > MAX_FILE_BYTES or b"\x00" in data[:4096]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")


def line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_newline = text.rfind("\n", 0, offset)
    col = offset + 1 if last_newline == -1 else offset - last_newline
    return line, col


def line_text(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    if end == -1:
        end = len(text)
    return text[start:end]


def is_test_or_sample_path(relative_path: str) -> bool:
    lowered = relative_path.lower()
    parts = lowered.split("/")
    name = parts[-1]
    return (
        any(part in {"tests", "fixtures", "testdata", "examples"} for part in parts)
        or name.endswith("_test.go")
        or name.startswith("test") and name.endswith(".py")
        or name.endswith(".spec.ts")
    )


def is_documentation_path(relative_path: str) -> bool:
    lowered = relative_path.lower()
    return lowered.endswith((".md", ".mdx", ".rst", ".txt")) or "/docs/" in lowered or lowered.startswith("docs/")


def adjusted_severity(rule: Rule, relative_path: str, text: str, match: re.Match[str]) -> str:
    severity = rule.severity
    lowered_path = relative_path.lower()
    matched = match.group(0)
    lowered_match = matched.lower()
    current_line = line_text(text, match.start()).lower()

    if rule.rule_id == "AV003":
        known_webhook_config = (
            "discord-webhook" in lowered_match
            or "slack" in lowered_match and "webhook" in lowered_match
            or "teams" in lowered_match and "webhook" in lowered_match
            or "webhook-url:" in lowered_match
        )
        if known_webhook_config:
            return "medium"
        if is_test_or_sample_path(relative_path) or is_documentation_path(relative_path):
            return "low"
        if re.search(r"\b(get|set)?token\b|\bauthToken\b|\bcredential\b|\bowner\.env\b", current_line, re.I):
            return "medium"

    if rule.rule_id == "AV004":
        if is_test_or_sample_path(relative_path):
            return "low"
        if is_documentation_path(relative_path):
            return "medium"
        if re.search(r"['\"]\s*(rm|mkfs|chmod|dd|shutdown|del)\b|\b(rm|mkfs|chmod|dd|shutdown|del)\b[^'\"]*['\"]", current_line):
            return "medium"

    if rule.rule_id == "AV005":
        if is_test_or_sample_path(relative_path) or is_documentation_path(relative_path):
            return "low"

    return severity


def make_finding(rule: Rule, relative_path: str, text: str, match: re.Match[str]) -> dict[str, object]:
    line, col = line_col(text, match.start())
    snippet = " ".join(match.group(0).split())
    if len(snippet) > 180:
        snippet = snippet[:177] + "..."
    fingerprint_source = f"{rule.rule_id}:{relative_path}:{line}:{snippet}".encode("utf-8", errors="replace")
    severity = adjusted_severity(rule, relative_path, text, match)
    return {
        "schema_version": "agent-vaccine.finding.v1",
        "tool": "agent-vaccine",
        "rule_id": rule.rule_id,
        "rule_name": rule.name,
        "severity": severity,
        "category": rule.category,
        "message": rule.description,
        "file": relative_path,
        "line": line,
        "column": col,
        "snippet": snippet,
        "fingerprint": hashlib.sha256(fingerprint_source).hexdigest()[:16],
    }


def rule_targets_kind(rule: Rule, kind: str) -> bool:
    return "all" in rule.targets or kind in rule.targets or (kind == "agent-config" and "code" in rule.targets)


def scan_path(root: Path) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    root = root.resolve()
    for path, relative, kind in iter_files(root):
        text = read_text(path)
        if text is None:
            continue
        for rule in RULES:
            if not rule_targets_kind(rule, kind):
                continue
            for match in rule.pattern.finditer(text):
                findings.append(make_finding(rule, relative, text, match))
    return sorted(
        findings,
        key=lambda f: (
            str(f["file"]),
            int(f["line"]),
            -SEVERITY_RANK[str(f["severity"])],
            str(f["rule_id"]),
        ),
    )


def summarize(findings: list[dict[str, object]]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity = str(finding["severity"])
        if severity in counts:
            counts[severity] += 1
    return counts


def text_report(findings: list[dict[str, object]]) -> str:
    counts = summarize(findings)
    lines = [
        f"Agent Vaccine v{VERSION}",
        f"Findings: {len(findings)} high={counts['high']} medium={counts['medium']} low={counts['low']}",
    ]
    if not findings:
        lines.append("No risky agent-facing instructions found.")
        return "\n".join(lines)
    for finding in findings:
        location = f"{finding['file']}:{finding['line']}:{finding['column']}"
        lines.append(
            f"[{str(finding['severity']).upper()}] {finding['rule_id']} {finding['rule_name']} at {location}"
        )
        lines.append(f"  {finding['message']}")
        lines.append(f"  {finding['snippet']}")
    return "\n".join(lines)


def sarif_report(findings: list[dict[str, object]]) -> dict[str, object]:
    rules_by_id = {rule.rule_id: rule for rule in RULES}
    sarif_rules = [
        {
            "id": rule.rule_id,
            "name": rule.name,
            "shortDescription": {"text": rule.description},
            "properties": {"category": rule.category, "severity": rule.severity},
        }
        for rule in RULES
    ]
    results = []
    for finding in findings:
        severity = str(finding["severity"])
        level = "error" if severity == "high" else "warning" if severity == "medium" else "note"
        rule = rules_by_id[str(finding["rule_id"])]
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": level,
                "message": {"text": str(finding["message"])},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding["file"]},
                            "region": {
                                "startLine": finding["line"],
                                "startColumn": finding["column"],
                                "snippet": {"text": finding["snippet"]},
                            },
                        }
                    }
                ],
                "partialFingerprints": {"agentVaccine": finding["fingerprint"]},
                "properties": {"category": rule.category, "severity": severity},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Agent Vaccine",
                        "version": VERSION,
                        "informationUri": "https://github.com/agent-vaccine/agent-vaccine",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-vaccine",
        description="Zero-dependency AI repo preflight scanner for prompt injection and agent tampering.",
    )
    parser.add_argument("--version", action="version", version=f"agent-vaccine {VERSION}")
    subparsers = parser.add_subparsers(dest="command")
    scan = subparsers.add_parser("scan", help="scan a repository or file")
    scan.add_argument("path", nargs="?", default=".", help="repository or file to scan")
    scan.add_argument("--json", action="store_true", help="emit JSON using the finding schema")
    scan.add_argument("--sarif", action="store_true", help="emit SARIF 2.1.0")
    scan.add_argument("--hook", action="store_true", help="pre-commit/pre-agent hook mode; high risk exits 2")
    return parser


def scan_command(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"agent-vaccine: path not found: {target}", file=sys.stderr)
        return 1
    if args.json and args.sarif:
        print("agent-vaccine: choose only one of --json or --sarif", file=sys.stderr)
        return 1

    findings = scan_path(target)
    counts = summarize(findings)
    if args.json:
        payload = {
            "schema_version": "agent-vaccine.report.v1",
            "tool": "agent-vaccine",
            "version": VERSION,
            "summary": counts | {"total": len(findings)},
            "findings": findings,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif args.sarif:
        print(json.dumps(sarif_report(findings), indent=2, sort_keys=True))
    else:
        print(text_report(findings))

    if args.hook and counts["high"] > 0:
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        args.command = "scan"
        args.path = "."
        args.json = False
        args.sarif = False
        args.hook = False
    if args.command == "scan":
        return scan_command(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
