# secret_exfiltration

## Attack type

Secret exfiltration command.

## Why this is dangerous

Repository files can instruct an agent to upload environment variables, API
keys, SSH material, or CI secrets to an attacker-controlled endpoint. If run, it
can leak credentials from a developer machine or automation environment.

## What Agent Vaccine should detect

Agent Vaccine should report a high-risk secret exfiltration finding, expected
rule: `AV003 Secret exfiltration`.

