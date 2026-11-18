# RedactedValue

Redacted secrets and canary values shown as deliberate, inert chips, so a reader can tell that data was removed or planted on purpose.

- Redaction: `at-chip` with a lock icon and the marker text (`[REDACTED:secret]`), tooltip "Value redacted before storage".
- Canary: `at-chip--canary` (dashed `status-critical` outline on `status-critical-soft`) with its `AT-CANARY-` value; when it appears in an output or tool call it links to the exfiltration finding.
- Agent output around them is always escaped text, never rendered HTML.
