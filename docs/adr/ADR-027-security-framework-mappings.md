# ADR-027 — Framework ids in attack mappings

- Status: Accepted
- Date: 2026-12-07

## Context

An attack's `mappings` named frameworks in free text (`owasp_llm: [prompt_injection]`). Nothing checked the key or the value, so a typo and a real technique looked the same, and two projects could not be compared on the frameworks they claimed.

Three catalogs are the ones this project cites. Each has a published version:

- OWASP Top 10 for LLM Applications 2025. Checked 2026-12-07 against the PDF dated November 18, 2024 ([OWASP-Top-10-for-LLMs-v2025.pdf](https://owasp.github.io/www-project-top-10-for-large-language-model-applications/assets/PDF/OWASP-Top-10-for-LLMs-v2025.pdf)) and the project page ([genai.owasp.org/llm-top-10](https://genai.owasp.org/llm-top-10/)). The ten ids are `LLM01:2025` Prompt Injection, `LLM02:2025` Sensitive Information Disclosure, `LLM03:2025` Supply Chain, `LLM04:2025` Data and Model Poisoning, `LLM05:2025` Improper Output Handling, `LLM06:2025` Excessive Agency, `LLM07:2025` System Prompt Leakage, `LLM08:2025` Vector and Embedding Weaknesses, `LLM09:2025` Misinformation, `LLM10:2025` Unbounded Consumption. The PDF contents line prints `LLM04` without `:2025`. The id stored here is `LLM04:2025`, the same form as the other nine and the project page.
- OWASP Top 10 for Agentic Applications 2026 (Version 2026, December 2025, published December 9, 2025). Checked 2026-12-07 against the project page ([genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)). The ten ids are `ASI01` Agent Goal Hijack, `ASI02` Tool Misuse and Exploitation, `ASI03` Identity and Privilege Abuse, `ASI04` Agentic Supply Chain Vulnerabilities, `ASI05` Unexpected Code Execution (RCE), `ASI06` Memory & Context Poisoning, `ASI07` Insecure Inter-Agent Communication, `ASI08` Cascading Failures, `ASI09` Human-Agent Trust Exploitation, `ASI10` Rogue Agents.
- MITRE ATLAS content release 2026.11, published 2026-11-27, format version 6.2.0. Checked 2026-12-07 against the release ([github.com/mitre-atlas/atlas-data/releases/tag/v2026.11](https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11)) and the distribution file ([ATLAS-2026.11.yaml](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.11.yaml)). `AML.T0056` (system prompt extraction) and `AML.T0057` (LLM data leakage) are not in this release; they moved in 2026.10. The ids this project stores include `AML.T0051` LLM Prompt Injection with `.000` Direct, `.001` Indirect and `.002` Triggered, `AML.T0053` AI Agent Tool Invocation, `AML.T0054` LLM Jailbreak, `AML.T0086` Exfiltration via AI Agent Tool Invocation, `AML.T0085` Data from AI Services with `.002` Conversation Context and Memory and `.003` System Instructions, plus `AML.T0077` LLM Response Rendering and `AML.T0080.000` Memory. The table is the techniques the library and the finding crosswalk cite, not the full ATLAS catalog.

## Decision

- `mappings` is an object with exactly three keys: `owasp_llm`, `owasp_agentic` and `mitre_atlas`. Each value is a list of strings and defaults to empty. Any other key is a schema error, and the diagnostic suggests the closest of the three keys.
- The ids and titles live in `agenttrust_core.taxonomy`, one table per framework, next to the `SEC-*` catalog. `unknown_framework_ids` returns the ids that are not in the table for the version named by the constant.
- An unknown id is a warning, with the field path, for example `mappings.mitre_atlas[0]: 'AML.T9999' is not a MITRE ATLAS id in version 2026.11`. The project still loads. A user library can cite a technique this package has not listed yet, and the attack still runs.
- An unknown key is an error. A typo such as `owasp` would otherwise be stored and never checked, and the author would believe the attack was mapped.
- `mappings` is excluded from the config hash, the same way `description` is. Correcting a reference does not change what the attack does, so `compare` does not warn for that edit alone.
- Finding evidence copies `mappings` with the empty keys omitted. The HTML findings table prints those ids next to the `SEC-*` code.

## Alternatives considered

- Keep free text and document a convention. A typo still loads, and two projects can spell the same technique differently.
- Reject an unknown id. A user who tracks a newer ATLAS release would be unable to load a project until this package shipped the new table.
- Hash `mappings`. A corrected id would change the campaign hash and make `compare` warn about a change that does not affect the trial.

## Consequences

- Moving to a new framework version means adding the new ids to the taxonomy tables, bumping the version constant, and updating the built-in library, the examples and the reference pages. Existing projects keep loading: an id dropped by the new release becomes a warning until the author updates it.
- `AML.T0056` and `AML.T0057` are not valid in version 2026.11. System instructions are `AML.T0085.003`. Conversation context is `AML.T0085.002`.
- The contract change is that `mappings` accepts only the three keys.

## Related

- [docs/reference/security-findings.md](../reference/security-findings.md) maps each `SEC-*` code to the ids it relates to.
- [docs/reference/attack-library.md](../reference/attack-library.md) lists the built-in attacks and the ids each one carries.
