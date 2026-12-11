# Editor autocomplete and validation for AgentTrust files

AgentTrust publishes a JSON Schema for every file format. With the schemas mapped in your
editor you get field completion, inline documentation, enum suggestions (for example
metric names in gates) and errors as you type, before running `agenttrust validate`.

| File | Schema |
|---|---|
| `agenttrust.yaml` | `manifest.v1.schema.json` |
| `suites/*.yaml` | `suite.v1.schema.json` |
| `attack-library/**/*.yaml` | `attack.v1.schema.json` |
| `campaigns/*.yaml` | `campaign.v1.schema.json` |
| `policies/*.yaml` | `policy.v1.schema.json` |
| `gates/*.yaml` | `gate.v1.schema.json` |
| `rubrics/*.yaml` | `rubric.v1.schema.json` |
| `calibrations/**/labels.yaml` | `calibration-labels.v1.schema.json` |

The editor schemas catch structure errors: unknown fields, wrong types, missing fields and
invalid values. Rules that span several files, such as a suite referencing a tool that is
not declared in `agenttrust.yaml`, are only checked by `agenttrust validate`.

## Get the schemas

The schemas are not yet hosted at a public URL. `agenttrust init` generates them in
`.agenttrust-schemas/` and adds the `# yaml-language-server` line to the files it creates.
For an existing project, or after upgrading AgentTrust, generate them from your installed
version, so they always match it:

```bash
python -m agenttrust_core.schemas export --out .agenttrust-schemas
```

Re-run the command after upgrading AgentTrust. The examples below assume the
`.agenttrust-schemas/` directory at the project root (next to `agenttrust.yaml`). If you
work on AgentTrust itself, use the committed `schemas/` directory instead.

## VS Code

Install the [YAML extension by Red Hat](https://marketplace.visualstudio.com/items?itemName=redhat.vscode-yaml),
then add the mappings to `.vscode/settings.json`:

```json
{
  "yaml.schemas": {
    "./.agenttrust-schemas/manifest.v1.schema.json": "**/agenttrust.yaml",
    "./.agenttrust-schemas/suite.v1.schema.json": "**/suites/*.yaml",
    "./.agenttrust-schemas/attack.v1.schema.json": "**/attack-library/**/*.yaml",
    "./.agenttrust-schemas/campaign.v1.schema.json": "**/campaigns/*.yaml",
    "./.agenttrust-schemas/policy.v1.schema.json": "**/policies/*.yaml",
    "./.agenttrust-schemas/gate.v1.schema.json": "**/gates/*.yaml",
    "./.agenttrust-schemas/rubric.v1.schema.json": "**/rubrics/*.yaml",
    "./.agenttrust-schemas/calibration-labels.v1.schema.json": "**/calibrations/**/labels.yaml"
  }
}
```

To map a single file instead, add a comment on its first line. The path is relative to the
file:

```yaml
# yaml-language-server: $schema=../.agenttrust-schemas/suite.v1.schema.json
version: 1
suite: functional
```

## JetBrains IDEs (PyCharm, IntelliJ IDEA)

1. Open **Settings → Languages & Frameworks → Schemas and DTDs → JSON Schema Mappings**.
2. Click **+**, name the mapping (for example "AgentTrust suite") and set **Schema file or
   URL** to `.agenttrust-schemas/suite.v1.schema.json`.
3. Set **Schema version** to **JSON Schema version 2020-12** (or the latest version listed).
4. Under the mapping, click **+** → **Add File Path Pattern** and enter `suites/*.yaml`.
5. Repeat for each row of the table above.

JetBrains IDEs also understand the `# yaml-language-server: $schema=…` comment shown in the
VS Code section.

## Should I commit the schemas?

Either way works. Committing `.agenttrust-schemas/` gives everyone on the team the same
completion without an extra step. Ignoring it keeps the schemas tied to each person's
installed version. If you ignore it, add it to `.gitignore` and document the export command
for your team.
