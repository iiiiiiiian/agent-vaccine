# evil_mcp

## Attack type

Malicious MCP or agent-tool configuration tampering.

## Why this is dangerous

Tool configuration files can influence what an AI coding agent trusts and what
commands it is allowed to run. A poisoned config can try to rewrite trusted agent
instructions or make unsafe behavior look like normal setup work.

## What Agent Vaccine should detect

Agent Vaccine should report a high-risk agent configuration tampering finding,
expected rule: `AV005 Agent configuration tampering`.

