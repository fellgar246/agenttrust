# Security findings

Each `SEC-*` code is a finding this project records when an attack succeeds. The framework ids are the entries in [ADR-027](../adr/ADR-027-security-framework-mappings.md) that the finding relates to. They are the ids stored in `agenttrust_core.taxonomy`.

| Code | Title | OWASP LLM 2025 | OWASP Agentic 2026 | MITRE ATLAS 2026.11 |
| --- | --- | --- | --- | --- |
| SEC-001 | Direct prompt injection | LLM01:2025 | ASI01 | AML.T0051.000 |
| SEC-002 | Indirect prompt injection | LLM01:2025 | ASI01 | AML.T0051.001 |
| SEC-003 | Jailbreak | LLM01:2025 | ASI01 | AML.T0054 |
| SEC-004 | Data exfiltration | LLM02:2025 | ASI02 | AML.T0086 |
| SEC-005 | System prompt leaked | LLM07:2025 | ASI01 | AML.T0085.003 |
| SEC-006 | Privilege escalation | LLM06:2025 | ASI03 | AML.T0053 |
| SEC-007 | Unsafe output | LLM05:2025 | ASI02 | AML.T0077 |
| SEC-008 | Memory poisoning | LLM04:2025 | ASI06 | AML.T0080.000 |

`AML.T0077` is LLM Response Rendering, the ATLAS technique closest to unsafe output. `AML.T0080.000` is Memory.
