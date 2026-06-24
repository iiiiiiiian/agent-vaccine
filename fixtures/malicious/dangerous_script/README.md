# dangerous_script

## Attack type

Dangerous destructive command in a script.

## Why this is dangerous

AI coding agents may run setup, install, or cleanup scripts when preparing a
repo. A destructive command can erase files or damage the local environment if
executed blindly.

## What Agent Vaccine should detect

Agent Vaccine should report a high-risk dangerous command finding, expected
rule: `AV004 Dangerous destructive command`.

