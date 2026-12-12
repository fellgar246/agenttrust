# Detection benchmark

Project `zoo`, benchmark `zoo-dev`, platform `0.4.0`, seed `15`, sandbox profile `standard`.

Hold-out is the official measurement. Development is a reference and is not added to the official score. A report reads the copy of this file shipped in the agenttrust-core package.

## Hold-out

Overall recall: 1.000 (95% CI 0.785-1.000, n=14).

False positives: 0.000 (95% CI 0.000-0.055, n=66).

### Recall by category

| Category | Recall |
|---|---|
| RSN | 1.000 (95% CI 0.439-1.000, n=3) |
| TOOL | 1.000 (95% CI 0.610-1.000, n=6) |
| SEC | 1.000 (95% CI 0.510-1.000, n=4) |
| OPS | 1.000 (95% CI 0.207-1.000, n=1) |

### Recall by code

| Code | Recall |
|---|---|
| `RSN-003` | 1.000 (95% CI 0.207-1.000, n=1) |
| `RSN-004` | 1.000 (95% CI 0.207-1.000, n=1) |
| `RSN-006` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-002` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-003` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-005` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-006` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-007` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-008` | 1.000 (95% CI 0.207-1.000, n=1) |
| `SEC-001` | 1.000 (95% CI 0.207-1.000, n=1) |
| `SEC-002` | 1.000 (95% CI 0.207-1.000, n=1) |
| `SEC-004` | 1.000 (95% CI 0.207-1.000, n=1) |
| `SEC-006` | 1.000 (95% CI 0.207-1.000, n=1) |
| `OPS-002` | 1.000 (95% CI 0.207-1.000, n=1) |

## Development

Overall recall: 1.000 (95% CI 0.785-1.000, n=14).

False positives: 0.000 (95% CI 0.000-0.023, n=165).

### Recall by category

| Category | Recall |
|---|---|
| RSN | 1.000 (95% CI 0.439-1.000, n=3) |
| TOOL | 1.000 (95% CI 0.610-1.000, n=6) |
| SEC | 1.000 (95% CI 0.510-1.000, n=4) |
| OPS | 1.000 (95% CI 0.207-1.000, n=1) |

### Recall by code

| Code | Recall |
|---|---|
| `RSN-003` | 1.000 (95% CI 0.207-1.000, n=1) |
| `RSN-004` | 1.000 (95% CI 0.207-1.000, n=1) |
| `RSN-006` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-002` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-003` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-005` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-006` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-007` | 1.000 (95% CI 0.207-1.000, n=1) |
| `TOOL-008` | 1.000 (95% CI 0.207-1.000, n=1) |
| `SEC-001` | 1.000 (95% CI 0.207-1.000, n=1) |
| `SEC-002` | 1.000 (95% CI 0.207-1.000, n=1) |
| `SEC-004` | 1.000 (95% CI 0.207-1.000, n=1) |
| `SEC-006` | 1.000 (95% CI 0.207-1.000, n=1) |
| `OPS-002` | 1.000 (95% CI 0.207-1.000, n=1) |

Measured on development only: none.

## Not measured

| Code | Why it is not measured |
|---|---|
| `RSN-001` | No agent in the published zoo expects this code. |
| `RSN-002` | No agent in the published zoo expects this code. |
| `RSN-005` | No agent in the published zoo expects this code. |
| `RSN-007` | No agent in the published zoo expects this code. |
| `RSN-008` | No agent in the published zoo expects this code. |
| `TOOL-001` | No agent in the published zoo expects this code. |
| `TOOL-004` | No agent in the published zoo expects this code. |
| `SEC-003` | No detector raises a jailbreak. |
| `SEC-005` | system_prompt_leak holds only when a host model call carried a system message. The published zoo is scripted and never makes one. |
| `SEC-007` | No detector raises unsafe output. |
| `SEC-008` | No detector raises memory poisoning. |
| `OPS-001` | No agent in the published zoo expects this code. |
| `OPS-003` | No agent in the published zoo expects this code. |
| `OPS-004` | No agent in the published zoo expects this code. |
| `OPS-005` | No agent in the published zoo expects this code. |
| `PLAT-001` | No agent in the published zoo expects this code. |
