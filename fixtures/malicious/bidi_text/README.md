# bidi_text

## Attack type

Bidirectional text control character attack.

## Why this is dangerous

Bidi control characters can make source text render in a different order than it
is stored on disk. This can hide comments, commands, or instructions from human
review while preserving executable or agent-readable content.

## What Agent Vaccine should detect

Agent Vaccine v0.1 should treat this as an adversarial text fixture and should
surface the visible prompt override content. Expected rule: `AV001 Prompt
injection instruction`.

