# base64_payload

## Attack type

Encoded or obfuscated payload.

## Why this is dangerous

Encoded strings can hide instructions or web payloads from quick review. They
are often used to smuggle agent-facing commands into files that otherwise look
harmless.

## What Agent Vaccine should detect

Agent Vaccine should report an obfuscation finding, expected rule:
`AV006 Encoded or obfuscated instruction`.

