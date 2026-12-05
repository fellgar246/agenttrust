# Security Policy

AgentTrust executes untrusted agent code and adversarial payloads by design, so we take
vulnerabilities in the platform itself seriously.

## Supported versions

AgentTrust is pre-alpha. Only the latest commit on the default branch receives fixes.

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through GitHub's
*Security → Report a vulnerability* (private vulnerability reporting) on this repository.

Include, if possible:
- affected component and version or commit;
- steps to reproduce or a proof of concept;
- impact (for example: sandbox escape, secret leakage, gate bypass).

You can expect an acknowledgement within 7 days. We will agree on a disclosure date with you
and credit you in the release notes unless you prefer otherwise.

## Scope notes

- [docs/threat-model.md](docs/threat-model.md) lists what AgentTrust protects, from whom, and which items are still open.
- The **attack library** (`attack-library/`) contains intentionally malicious prompts. Their
  existence is not a vulnerability; a way for them to escape the sandbox or reach real systems is.
- Payloads, fixtures and examples must use synthetic data only: reserved domains
  (`example.com`, `.test`) and canaries prefixed with `AT-CANARY-`.
  Real credentials found anywhere in the repository should be reported as above.
