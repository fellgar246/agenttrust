# Gates in continuous integration

`agenttrust gate check` decides a run that is already stored. It does not run the
candidate again. When a gate sets `on_inconclusive.action: rerun` (the default) and
a trial-rate condition is inconclusive, the check can add rounds of trials in a new
run that extends the original. `--no-rerun` skips that. The examples used by this
repository's CI set `action: none`, so those jobs do not add trials.

A round is one new attempt on every case of the condition. The interval after a
rerun is a Robbins interval for the mean of those cases ([ADR-029](../adr/ADR-029-sequential-mean-of-fixed-cases.md)),
not a claim about a new case. The check stops when the condition decides, when
`max_extra_trials` is used up (default 200), when the next round would pass
`defaults.budget_usd`, or when an extra attempt has no cassette. The original run
is not changed. A later check reuses the extension instead of spending again, also
with `--no-rerun`. An extension stopped by Ctrl-C is reused too: its conditions
are marked `cancelled` and decided on the trials every case has.
`latest` and `branch:<name>@latest` skip a fresh baseline and this extension.

The extension cost on the gate decision is the spend incurred by the added
trials. Replay extensions report zero spend.

For a fresh baseline, set `baseline_mode: fresh` on the gate or use
`agenttrust compare --fresh`. The baseline runs at its recorded Git commit
using the candidate's seed, cases, attempts, sandbox profile and model mode.
Replay reads the historical project's cassettes without spending the run
budget. A live baseline uses the invoking project's host credentials.
Use a replay or live candidate when requesting a fresh baseline of a model run.

`max_extra_trials: 200` is a limit, not a sample size that decides a small effect.
With 20 cases and a 5 percentage point effect, that cap decides about 13.5% of the
time. Extra trials needed when every trial passes, beyond the first round, at 95%:

| Cases | Threshold 0.50 | Threshold 0.80 | Threshold 0.95 |
| --- | --- | --- | --- |
| 4 | 8 | 56 | 1,168 |
| 10 | 10 | 50 | 1,070 |
| 20 | 0 | 60 | 1,000 |

A GitHub Actions workflow runs the suites, then asks the gate.

Copy [`examples/ci/github-actions.yml`](../../examples/ci/github-actions.yml) to
`.github/workflows/gate.yml`. This repository runs the same jobs on
`examples/quickstart`.

- The quickstart uses the `standard` sandbox profile: each trial runs in the
  AgentTrust runner image, on the Docker daemon of the GitHub runner. The image is
  not published yet, so the job builds it first with
  `uv run python -m agenttrust_sandbox.images build`, from the AgentTrust workspace.
  Without it, `agenttrust run` exits 2.
- `agenttrust run` exits 1 when cases fail and the run is stored. The workflow
  continues, and the gate decides. Exit 2 stops the job: the run did not finish.
- The gate writes a Markdown summary. The job appends that file to the step
  summary. On a pull request, a second job comments with the same Markdown.
- Before it writes the summary or the JUnit file, `gate check` scans them for
  possible secrets, with the project's `redaction:` settings and the secrets it
  loads. A hit stops the gate with exit code 2: no file is written and no decision
  is saved. The output names the file, line, column and kind, never the secret.
- The workflow also runs `agenttrust scan` on every file it publishes: the step
  summary, the uploaded artifact and, through that artifact, the pull request
  comment. Each publishing step runs only when its scan passed
  (`if: always() && steps.<id>.outcome == 'success'`), so a finding fails the job
  and nothing is published, even when the gate failed earlier. Keep that pattern
  for any file you add to the workflow.
- The comment job is the only one that can write to pull requests. Its script
  reads the summary file and does not receive secrets. If GitHub refuses the
  comment, as it does for a fork, that step does not fail the workflow.
- Actions are pinned by commit SHA. The default token can read the repository.
- GitLab CI is not included. It cannot be exercised by this repository's CI.

The quickstart production gate requires the staging gate. A blocking requirement
fails the later gate. The job checks `production`.

The workflow runs the suites with `--campaign security-baseline`, so the run also holds
the attacked trials. The production condition `no-successful-attacks` has
`campaign: security-baseline` and decides on those trials; the other conditions decide
on the clean ones. Without `--campaign`, that condition has no data and is skipped,
which makes the gate a warning instead of a pass.

After the run is stored, the workflow can send its traces to a collector. The step
runs only when the repository variable `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set:

```bash
uv run agenttrust traces export latest --project examples/quickstart
```

Headers come from `OTEL_EXPORTER_OTLP_HEADERS` and are not printed. A trace that
still contains a possible secret is not sent. See [Export traces](otlp.md).

## LangGraph model changes

The LangGraph example has a separate `model-release` check for changing only the
model snapshot. CI replays the historical prompt as `tag:prod-current` and the
candidate with the same prompt, cases and seed. It checks the candidate's explicit
run ID first with `--no-rerun`, then with adaptive reruns enabled. Each extra
attempt needs its own cassette. The check uses four fixed cases and allows two
extra rounds of four trials each.

The historical model and candidate both passed 12 of 12 trials. The initial
decision was `INCONCLUSIVE`. The candidate's success interval was 0.758–1.000,
straddling the required 0.90. The regression condition passed with a paired
interval of 0–0 and a five-percentage-point limit.

The candidate passed all eight extra trials. The Robbins success interval after
reruns was 0.658–1.000, and the gate reached `max_extra_trials`. The regression
condition still passed. The four cases left too much uncertainty about the
absolute success rate, so the final decision stayed `INCONCLUSIVE` and blocked
the change. The paired bootstrap interval has no sequential guarantee. The PR's
LangGraph comment contains both decisions and comes from a separately scanned
artifact.

The demonstration pull request
[fellgar246/agenttrust#4](https://github.com/fellgar246/agenttrust/pull/4) changes
only the model snapshot and stays unmerged. See its
[CI run](https://github.com/fellgar246/agenttrust/actions/runs/49627130924) and
[model comparison comment](https://github.com/fellgar246/agenttrust/pull/4#issuecomment-7747136102).

## Evidence references

A stored decision cites ids only. A zero-tolerance condition on `attack_successes`
lists up to 20 trials that succeeded, each as `trial:<trial id>`. When that trial
has the attack evaluator's `SEC-002` finding, the delivery span and the first span
where the goal was met follow it:

```text
trial:<trial id>
span:<trial id>/<delivery span id>
span:<trial id>/<goal span id>
```

`gate check --format json` and the stored decision include these references. The
Markdown summary and the JUnit file do not.

## Quarantine unstable cases

Set `quarantine: quarantine.yaml` in `agenttrust.yaml`, then run
`agenttrust quarantine update` where the project has run history. The command
creates the file if needed. Review and commit it with the project so CI can use
it with an empty local result store. The file records the agent configuration
hash, suite, case, entry time, reason, and evidence run IDs and success rates.
New entries print commands for inspecting their evidence. Use the update command
to manage the file. `agenttrust validate` checks the referenced file and its format.

The update uses completed clean suite trials for the current agent configuration.
It skips runs that stopped early, model replay, fresh baselines, and adaptive
extensions. A run with no counted trials for the case does not advance its
window. Each observation is the case's success rate in one run, over its
passed, failed, and timed-out trials. Above 90% is a pass, below 10% a failure,
and from 10% to 90% inclusive a mixed result. The last three observations put
the case in quarantine when one of them is mixed or when they alternate (pass,
failure, pass or failure, pass, failure). A single change of direction, such as
pass, pass, failure, is a regression or a fix and stays visible to the gate. The
entry reason states the pooled trials across the three runs. Three further
observations all below 10% or all above 90% release it. A case that
consistently fails can block again after release. Entries from other agent
configurations stay in the file and only apply to their own version.

Each run stores the quarantine it started with. Reports show the case's current
success rate and when it entered quarantine. Run metrics still include every
case. A gate excludes quarantined cases from clean task quality conditions,
including baseline comparisons, where the candidate quarantine applies to both
sides of the pair. A case declared `critical` on either side stays in the comparison.
Zero-tolerance conditions, policy violations, findings, and security and attack
metrics retain their data. A quality condition with every matching case in
quarantine is skipped with a reason. The decision records the case IDs and the
number excluded per condition.

Adaptive reruns use the same quarantine as their base run. If a security
condition needs a full round that would include a quarantined case, the gate
keeps the condition's result and applies its usual inconclusive policy.

## Measure adaptive gate stability

The repository's `gate-stability` job runs the scripted quickstart once with a
fixed seed. It checks that same stored run ten times in gVisor, starting each
check from a fresh copy of the base store. Each check must complete an adaptive
extension with extra trials. This tests the decision and rerun with fixed inputs.
Model behavior in live calls, a different run or seed, and the benchmark zoo are
outside this check.

The temporary gate selects the three functional quickstart cases that use
scripted behavior and tool mocks without an LLM judge. This lets the extra trials
run without new model calls or cassettes. The production gate and its expected
outcomes are independent of this job.

The comparison keeps the base run ID, condition outcomes, exact numbers,
intervals, reasons, warnings, quarantine exclusions, evidence and rerun counts
and costs. It omits each decision's ID, creation time, signature and input digest
because the digest includes the generated extension ID. It preserves extension
presence and maps evidence from its trials to the suite, case and attempt.
References to base trials are compared as recorded.

Each decision is compared with the first. At least 98% must match, which means
all ten must match in this job. The `gate-stability` artifact shows the percentage,
extra trials per check, elapsed time and any differing condition fields. A check
that fails to execute or adds no trials fails the job and is not counted as a
different decision.

Run the same check locally with a standard Docker sandbox using
`uv run python scripts/gate_stability.py --report /tmp/gate-stability.txt`.
The project and stores used by the check live in a temporary directory.

## Sign and verify a gate decision

Set `AGENTTRUST_SIGNING_KEY` in the environment of `gate check`. Use a random
key, for example one generated with `python -c 'import secrets; print(secrets.token_hex(32))'`.
The command uses the exact UTF-8 bytes of the value, with a minimum of 32
bytes. It does not decode hex or base64 or load a key from the project's
`.env`. Keep the value in a secret manager. An unset or empty key leaves the
decision unsigned and sends a warning to stderr. A short key fails the command.

The signature authenticates the canonical JSON of the stored decision,
including its input digest and timestamp. The HMAC uses a shared key. Anyone
holding that key can make or verify a signature, so a valid signature does
not establish public authorship. Verification covers the stored decision and
digest. It does not rebuild the run, evaluate the gate, or recompute the digest.

Run `agenttrust gate verify <decision-id> --project <directory>` with the same
key. Exit code 0 means the signature verified. Code 1 means the decision is
unsigned, corrupt, or failed verification. Code 2 means the key or stored
decision could not be obtained or the command was used incorrectly.
`gate status` shows whether a signature is present. Use `gate verify` to
authenticate it.

To rotate, provision a new random key for new decisions and retain the old key
securely for as long as you need to verify its decisions. The signature
contains a short SHA-256 fingerprint to help identify that key. It is public
metadata, so a key chosen from a predictable set is unsuitable.

In GitHub Actions, use an environment restricted to trusted refs, such as
pushes to `main`. Store `AGENTTRUST_SIGNING_KEY` as an environment secret
and provide it only to the steps that check or verify the gate. The repository
workflow uses the `gate-signing` environment for trusted pushes and an
ephemeral key to exercise signing when the persistent secret is unavailable.
A durable signature is available as the scanned `signed-gate-decision` artifact.
The example PR workflow runs unsigned and works for forks. To verify a
downloaded decision, put its JSON in the project's result store under
`gate-decisions/<decision-id>.json` and invoke `gate verify` with its key.

## Overrides

An override is a new record linked to a stored decision. It does not change the
decision, and a later `gate check` still applies the conditions.

```bash
agenttrust gate override gdc_01J... \
  --justification "accepted for this release window" \
  --approver ada \
  --expires 2099-01-01
```

A date expires at the end of that UTC day. The record is
`.agenttrust/gate-overrides/<ovr_id>.json`. It keeps who approved it, when it was
recorded, the justification and the expiry. Writing the same id twice is rejected.
