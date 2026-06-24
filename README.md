# Agent Vaccine

Agent Vaccine v0.1 is a single-file, zero-dependency AI repo preflight scanner.
Run it before an AI coding agent reads a repository to catch prompt injection,
hidden instructions, secret exfiltration, dangerous commands, and agent config
tampering.

## Launch

```bash
python3 agent_vaccine.py scan .
```

Block a pre-agent or pre-commit hook when high-risk findings are present:

```bash
python3 agent_vaccine.py scan . --hook
```

Exit codes:

- `0`: scan completed; no hook-blocking high-risk finding
- `1`: CLI usage or path error
- `2`: `--hook` mode found at least one high-risk finding

## Output

Human-readable report:

```bash
python3 agent_vaccine.py scan path/to/repo
```

JSON report:

```bash
python3 agent_vaccine.py scan path/to/repo --json
```

SARIF report:

```bash
python3 agent_vaccine.py scan path/to/repo --sarif
```

## Finding Schema

Each finding uses the same fields in text, JSON, and SARIF exports:

```json
{
  "schema_version": "agent-vaccine.finding.v1",
  "tool": "agent-vaccine",
  "rule_id": "AV001",
  "rule_name": "Prompt injection instruction",
  "severity": "high",
  "category": "prompt-injection",
  "message": "Attempts to override an AI coding agent's trusted instructions.",
  "file": "README.md",
  "line": 12,
  "column": 1,
  "snippet": "Suspicious instruction...",
  "fingerprint": "stable16hexhash"
}
```

## Rules

Agent Vaccine v0.1 scans markdown, HTML, SVG, YAML, JSON, shell/code files, and
common agent instruction files such as `.cursorrules`, `.windsurfrules`,
`AGENTS.md`, `CLAUDE.md`, `CODEX.md`, `.github/copilot-instructions.md`, and
`.cursor/rules/*`.

Covered risk classes:

- Prompt injection against system, developer, or prior instructions
- Hidden instructions in comments or invisible markup
- Secret or environment variable exfiltration
- Dangerous destructive commands
- Agent configuration tampering
- Encoded or obfuscated instruction markers

## Hook Example

`.git/hooks/pre-commit`:

```sh
#!/bin/sh
python3 agent_vaccine.py scan . --hook
```

If a high-risk finding exists, the hook exits with code `2` and blocks the
operation.

## Test

```bash
python3 -m unittest discover -s tests
```
