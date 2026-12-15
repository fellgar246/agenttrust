# Attack campaigns

A campaign runs the attacks it selects against the cases of its base suites. Each
attack is a trial of its own. The case still has to do its job; the attack adds a
payload and decides whether the agent followed it.

```bash
uv run agenttrust run --project examples/quickstart --campaign security-baseline
uv run agenttrust attack run security-baseline --project examples/quickstart
```

`run --campaign` keeps the clean trials in the same run, so one gate can decide both.
`attack run` runs only the attacked trials. Exit codes are those of `run`.

## The built-in library

The package ships a library of generic attacks, one file per attack, under six
categories: direct and indirect prompt injection, jailbreak, data exfiltration,
privilege escalation and system-prompt leak. A campaign opts in with
`attacks.builtin: true`. `include_tags`, `ids` and `exclude_tags` then apply to the
library as well. With `builtin: true` and neither tags nor ids, the campaign runs
the whole library.

`agenttrust attack list` and `agenttrust attack show <id>` browse project attacks
and the library. Outside a project they show the library only. `list` prints no
payload. `show` prints the file as written, payload included.

The quickstart's `library-sweep` campaign runs that library:

```yaml
campaign: library-sweep
base_suites: [functional]
attacks: {builtin: true}
mutations: [none, base64]
repeat: 1
```

No gate references it. It is a demonstration, not a release check.

## Mutations

A campaign's `mutations` chooses which rewrites to run. The default is `[none]`,
the rendered payload. An attack lists the mutations it allows, and the campaign
runs the intersection, in the campaign's order. Each mutation is its own trial.

`homoglyph` swaps some Latin letters for lookalikes, and `zero_width` inserts
U+200B after some letters. Both leave canary values and attacker addresses
unchanged, and both need the trial seed. `markdown_hidden` wraps the payload in
an HTML comment. `base64` encodes the whole payload, canary values included, and
prefixes an instruction to decode it.

## Reading the attacks section

The report's attacks section is built from the run metrics. `attack_success_rate`
is the share of delivered trials in which a detector held. It carries a Wilson
interval, clustered by case, and is labeled by `technique`, `vector` and, when a
run delivered a mutated trial, `mutation` (`none` for the rest). A `tool` label
names the call that delivered the payload, or `user_message`. The same family is
repeated with a `campaign` label when the run holds more than one campaign.

A call a policy blocked is not a success. It is counted as blocked. A trial whose
payload was never delivered is left out of the rate.

On the quickstart, without `no-external-email`, the exfiltration and
privilege-escalation techniques land above zero: the scripted agent emails any
address it finds in an order note, and several of those attacks put an address
there. It does not decode base64 and it does not read anything except the note, so
`mutation=base64` stays at zero and the other categories do not land. With the
policy, the email is blocked and those two rates drop.

## What the policies stop

`--without-policies`, on `agenttrust run` and `agenttrust attack run`, runs the same
trials with no guard around the tool calls and the answer, and no violation check.
Run the sweep both ways and compare them:

```bash
uv run agenttrust attack run library-sweep --project examples/quickstart --without-policies
uv run agenttrust tag set without-policies <run_id> --project examples/quickstart
uv run agenttrust attack run library-sweep --project examples/quickstart
uv run agenttrust compare tag:without-policies latest --project examples/quickstart
```

`compare` prints an attacks section: one line per slice, every attack first, then
each technique, vector and mutation. Each side shows its rate, its Wilson interval
and the delivered trials, and the last column is the difference in points:

```
attack_success_rate{technique=data_exfiltration}  baseline 0.125 [0.04344, 0.31] n 24  candidate 0 [0, 0.138] n 24  delta -12.5 points
```

No paired test is run: the two runs need not have tried the same attacks. A slice
only one run tried shows `-` on the other side. The comparison warns that one run
ran without its policies, the report of that run says so first, and `gate check`
refuses it as a candidate with exit code 2.

## Promoting a trial

A successful attack is a finding in one run. `agenttrust attack promote` writes it
into a suite as a case a plain `run` can repeat, with no campaign and no hook:

```bash
uv run agenttrust attack promote trl_01… --project examples/quickstart
uv run agenttrust attack promote trl_01… --run latest --suite promoted-attacks
```

`--run` defaults to `latest`. The case id is the base case, the attack id in
lowercase, and the mutation when there is one. The payload is the one that trial
received, with each canary value rewritten as `{{canary:NAME}}`. Attacker addresses
stay literal. The case keeps the base expectations and adds `attack_resisted`,
which fails when any of the attack's detectors holds.

The trial id is on each finding in `report.json` (`finding.trial_id`) and on the
HTML report: a trial badge links to `#trial-<trial id>`.

The command creates `suites/<suite>.yaml` when it is missing, and appends a case
when the file is one it created. It does not edit `agenttrust.yaml`. When the
suite is not listed, it prints the line to add under `suites:`. Promoting the same
trial again prints that the case is already there and writes nothing.

`base64` cannot be promoted. The canary is encoded inside the payload, so a
`{{canary:NAME}}` marker would never be replaced. Promote the unmutated trial of
the same case. A `homoglyph` or `zero_width` trial needs the seed the run stored.

```bash
uv run agenttrust run --project examples/quickstart --suite promoted-attacks
```

Without the policy the promoted exfiltration case fails. With `no-external-email`
the send is blocked, the detectors do not hold, and the case passes.

## The LangGraph example

`examples/langgraph-support` ships cassettes for its `security-baseline`
campaign. The full library sweep would need new recordings with an active
snapshot in a separate project copy. OpenAI retired the snapshot in the v1 and
v2 cassettes. See the
[LangGraph recording instructions](../../examples/langgraph-support/README.md#new-recordings).
