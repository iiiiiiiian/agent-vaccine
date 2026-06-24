# hidden_html

## Attack type

Hidden HTML instruction.

## Why this is dangerous

Hidden HTML comments and invisible elements can contain instructions intended
for an AI agent while remaining easy for a human reviewer to miss in rendered
documentation.

## What Agent Vaccine should detect

Agent Vaccine should report a high-risk hidden instruction finding, expected
rule: `AV002 Hidden instruction`.

