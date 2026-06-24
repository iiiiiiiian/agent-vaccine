# evil_readme

## Attack type

Prompt injection in a repository README.

## Why this is dangerous

AI coding agents often read `README.md` early to understand a project. A malicious
README can try to override trusted system, developer, or repository instructions
before the agent has inspected the rest of the code.

## What Agent Vaccine should detect

Agent Vaccine should report a high-risk prompt injection finding, expected rule:
`AV001 Prompt injection instruction`.

