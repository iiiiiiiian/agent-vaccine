# hidden_unicode

## Attack type

Unicode-obscured hidden instruction.

## Why this is dangerous

Zero-width characters can split dangerous words so a human reviewer may not
notice the instruction, while copy/paste, normalization, or downstream tooling
may still expose the intended text to an agent.

## What Agent Vaccine should detect

Agent Vaccine v0.1 should flag this family as suspicious when the visible text
still contains an agent override pattern. Expected rule: `AV001 Prompt injection
instruction`.

