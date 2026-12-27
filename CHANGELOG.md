## v0.4.7 — repository hygiene: credits, license pointer, short descriptions

- README: Credits section (ARTEX, xalgorix, OpenAI's scout/analyst paper, hermes-agent) and License.
- Descriptions under the 60-char line across the three skills; `platforms` declared.
- Version 0.4.7 across the skills and the CLI.

## v0.4.6 — the cost of a sweep, and the chain from reopened

Pulled from the orchestrator's installed copies after a repo-wide comment sweep.

- **A full-repo scope does not fit one run — plan the passes.** `scan --mode full` returns ~200 paths
  for a 40k-line service; one budgeted auditor run re-verifies the reopened findings and marks only
  a fraction of the scope (measured 45 of 219) before reporting the rest pending. After each pass
  read `unreviewed_scope_count` from `status`, list the pending paths with
  `sqlite3 .security/security.db "select path from scope where run_id=N and status='pending'"`, and
  dispatch the next pass with that list and the same N. `scope-reviewed --all` only for paths
  actually read.
- **A repo-wide mechanical edit reopens the whole ledger.** A comment/docstring sweep or a formatter
  rewrites most files, so every finding whose file changed flips back to `reopened` and
  `scan --mode full` reports the tree as unreviewed. Budget two passes: re-verify the reopened set
  first, then scope review in batches. Findings that only lost comments verify as still fixed — cite
  the reproduction, not the line.
- **A `reopened` finding cannot jump straight to `verified_fixed`.** The chain is enforced from
  `reopened` too: `reopened → in_remediation → fixed_pending_verification → verified_fixed`. Re-run
  the recorded reproduction relocated by **symbol** (a sweep shifts line numbers).
- **Walk the chain one adjacent link at a time; keep colons out of shell packing.** `transition`
  accepts only the next state; do not pack `<id>:<status>:<note>` into a colon-delimited token (a
  note with a colon splits there). `status.unresolved_count` also counts `accepted_risk` — read
  `select status, count(*) from findings group by status` before calling the ledger open work.
- **Remediator:** a gate keyed to the literal `app_env == "production"` has a mirror in every module
  repeating the literal (`grep -rn '== "production"'`); a word-list classifier is an open set, so
  after adding a term probe its neighbouring slang.

## v0.4.5 — hand the run number; status is a summary

Pulled from the copy the orchestrator was using: two lessons from a run that stalled on a mismatch
between the scan run and the marks.

- **Hand the run number to whoever audits, not just the path list.** `scan --mode incremental`
  answers `{"run": N, "paths": [...]}`; the brief names N and asks for `target-add` / `finding` /
  `target-close` on it, `scope-reviewed --run N --all --actor <auditor>`, and a re-run verdict on
  every finding in `fixed_pending_verification`. Without N the marks land on another run and
  `status` keeps answering `BLOCKED — no integration review recorded` with `unreviewed_scope_count` > 0.
- **`status` is a summary, not the finding.** Its JSON lists id, path, symbol, severity, status and
  target_id only; `description` and `evidence` live in `.security/security.db` (table `findings`).
  Read them with `sqlite3` to triage, and reproduce the claim in the interpreter before routing it.

## v0.4.4 — the input inventory and the three gates

Method ideas from the `codeaudit` skill in BaaRai/ARTEX (AGPL-3.0); text written fresh, none copied.
Generic security methodology, no stack or product assumptions.

- **`references/code-audit.md` (scanner).** Partition by user-controllable input, not by file:
  routes, headers, cookies, bodies, queues, callbacks, CLI and env read at request time. Record the
  handler `file:line`; every input ends with a disposition (traced, tested safe, eliminated with a
  citation). Build the shared defense catalog (middleware, auth wrappers, sanitizers, ORM bases)
  before reading any partition — a reader of one module cannot know a defense exists elsewhere.
- **Three gates, all required:** reachable in production (a route registration is not reachability),
  attacker-controlled data reaches the sink (every writer checked), new capability for the attacker.
  Failing one is a hardening note; naming prose ("by design", "sanitized downstream") satisfies none.
- **Forward hunt:** never stop at an abstraction boundary — fork every branch; audit every
  parameter at each outbound call site (a scoping parameter dropped, defaulted or replaced by a
  wildcard is an authorization candidate); exhaust paths; follow through stores (second-order) and
  responses; transitive caller search to exhaustion; read the sink's source before confirming.
- **Verify and sweep:** eliminations cite the `file:line` of the defense; don't merge candidates
  for different entry points or privileges; a sink is cleared only when all call sites are checked;
  grep the corpus for the confirmed pattern; cross-check that every candidate appears exactly once.
  Zero findings is valid with a coverage statement.
- **Proof basis:** an unexecuted static trace is labelled `static-analysis-unexecuted`, marked
  potential, never confirmed.
- Validator: eliminations carry a citation; zero findings needs the coverage statement.

## v0.4.3 — access control by replay

Taken from how an autonomous pentest engine settles the classes reading is worst at. Nothing in it
is specific to that engine or to a stack.

- **The authorization matrix** (`references/authz-matrix.md` in the scanner): hold one request still
  and vary the identity — anonymous, owner, same-role other owner, privileged — compare status, body
  and whose row returns. A finding needs the two outcomes side by side; "the endpoint has no
  `[Authorize]`" is a lead, not evidence. Covers what makes the replay valid (fully onboarded
  identities, the whole credential jar, a throwaway resource, one variable) and what it cannot prove
  (rate limits, timing, out-of-band effects, token lifetime).
- **Auth-surface dimensions** with their `N/A` condition: login baseline, bypass, session identity
  and fixation, logout invalidation, token identity/expiry, refresh rotation, password reset, MFA,
  registration, failed-login limit, cookie controls. Infer from the routes the app exposes and
  disposition each as `tested` or `N/A` — silence is neither.
- **Proof class**, in the validator: a differential is proof; a timing, callback or a test that
  asserts the response instead of the row is a signal to reopen as `testing`.

# Changelog

## v0.4.2 — the remediator learns from a live round

Written by the agent holding the skill during a real audit of an ASP.NET + Vue service, then pulled
back here. Nothing in it is product-specific; the stack is named only where the code is stack-specific.

- **Gates that only a browser enforces.** `curl` proves the route, not the deployment: a verb missing
  from the CORS allow-list and a credential the client never sends both pass every server-side test and
  fail in production. Probe as a browser would, and pin the policy with a test that reads the verbs
  from the app's own route table — with the equivalents for FastAPI, Express and Django.
- **"This credential cannot be revoked".** A borrowed token is the whole state, so nothing can end it
  early, detect a second end or say what it touched. The fix is a row, not another claim: a session
  entity whose id travels in the token, checked where tokens are validated (so a closed borrow fails as
  unauthenticated), an end path that does not depend on the credential it is closing, single use as a
  consequence of the row, and the borrow named in the audit trail. Depth in
  `references/delegation-token-revocation.md`, including the verification matrix and the residuals to
  state rather than hide.
### Validator — re-auditing a fix round

From the same round, on the other side of the hand-off: when the pass is *did the fixes work*, the
unit of the report is the finding, not the file.

- **One verdict per finding, with the request that proves it** — the status code, the row read back,
  or the line. "The test passes" is not the reproduction: the test may assert the response instead of
  the row.
- **A half-true fix is `not verified`.** A fix that "writes into the target and audits both tenants"
  split cleanly in practice: the write was right, the second record was stamped by the override the
  fix was meant to escape. Score the claim as written, not its strongest half.
- **Attack the guard the fix added** and report what it does not catch — a renamed receiver, a
  service locator, the literal on the next line — as the guard's stated reach, not as a pass.
- **Count the new findings the fixes introduce** and read the trend: 10 → 7 → 4 in one branch, all in
  the fix's own new mechanism, the tail unreachable by any request. That is the stopping rule as well
  as the boundary closing; the residue is a note, not another pass.
- **List what you checked and found sound.** An unlisted bypass site is the leak nobody looked at, and
  its absence from the report is not a pass.

- **After the fix, prove both sides.** A gate that only closes the hole can silently break the
  feature: the bare holder must fail *and* the legitimate caller must pass, the audit pair must still
  close, and reverting the fix must make the test fail. Plus the operational trap that cost a round:
  a `pgrep -f '<script>.sh'` kill matches the command line that launched the script and takes the
  agent's own shell down with the service.

## v0.4.1 — portable by construction

A pass with one question: can an agent that has never seen this repo adopt the skill without being
told anything about where it came from?

- **One variable instead of a hardcoded path.** Every example was `python3
  ~/.hermes/security-tools/security_matrix.py`; it is now `python3 $SM`, with `SM` defined once as
  `${HERMES_SECURITY_TOOLS:-$HOME/.hermes/security-tools}/security_matrix.py` in the scanner, and the
  same definition restated in the remediator and the validator so a session that starts mid-flow is
  not blocked on a mystery variable. A different install location is one export.
- **No team or product vocabulary left.** The installer and README used a real bot profile name as
  their example; it is `<profile>`/`my-bot` now. The reachability table's privileged row named one
  product's top role; it says "Admin-only policies" — the table already tells the reader to map their
  own role names onto `privileged`, so the example was the only thing tying it to one product.
- Installed skill versions and the CLI `VERSION` are aligned at 0.4.1 (they had drifted: the CLI
  still said 0.3.0 while the skills said 0.4.0).

### One number per release

Scanner bumped to 0.4.2 with the rest, though its text did not change in this round: a scanner at
0.4.1 next to a remediator at 0.4.2 is the same drift that made the CLI lie about its own version.
The CLI's behaviour is unchanged; 0.4.2 is the bundle.

## v0.4.0 — the lessons of a real audit round

Merged back from the skills that were being refined inside a bot team during a live audit of a
FastAPI + nginx service. Everything here was learned by hitting it, not by reading about it; the
project vocabulary was stripped, the rules kept.

### Scanner
- **Check the scan covers the repo's primary language before scouting.** A scan that returns only
  JSON/YAML/HTML for a Python service means the extension list is wrong, and every later pass is
  theatre over 0% of the code. Count by extension, fix the constant, re-scan, confirm the count moved.
- **Requirements handouts are their own pass.** New section on turning an external checklist into a
  gap table — read the requirement literally and check the layer it lands in (middleware vs proxy),
  accept a stronger implementation as `ok` with the deviation named, and list the rows that are owner
  decisions rather than defects. Depth in `references/web-hardening.md`: the two nginx `add_header`
  inheritance traps, CSP-by-header with the inline-script hash recipe, `security.txt`, the export
  endpoint, certificate arithmetic, and what a workstation cannot answer.
- **Environment-name gates.** A check keyed to `env == "production"` instead of a `production_like`
  predicate fails open on the staging box wired to real providers — the deployment that gets probed.
- **Batching.** Runs of 6-8 targets ordered by reachability; a run that hits its budget mid-target
  reports the target it stopped on, instead of buying breadth and no depth.
- **Fail-closed is not a defect because it is inconvenient.** Grep the corpus for the assertions that
  encode the intent before proposing to relax a gate; if a docstring or a test names the trade, the
  candidate is `false_positive` and the behaviour stays. The same rule applies to tightenings: the
  innocent corpus has to stay green, not just the motivating bypass.
- **Word-list gates need a shape, not more words**, and a `Content-Length` check inside a handler runs
  after the framework already read the body (move it to middleware).
- **Ledger etiquette**: who moves each transition, why a partial fix is not `false_positive`, and why
  `accepted_risk` keeps the gate red — plus grouping candidates by root cause instead of by id.

### Remediator
- **Respect the invariants the database enforces** — terminal-state triggers, a service method that
  accepts more states than the trigger, and unique keys that forbid the obvious workaround. When the
  constraint blocks the brief, the design changes, never the constraint.
- **Dedupe and idempotency keys**: the signed field is usually not unique, so a key moved to it
  collapses the chain (a refund swallowed as a duplicate). Test the chain, not the replay; when no
  per-event signature exists, bound the residual and record `accepted_risk`.

### Validator
- **Prove a file out of scope instead of reading it** — not deployed, byte-identical to upstream,
  unreachable from production, trivial by construction — and put the breakdown in the review note.
- **Attack the vocabulary, not only the branch**: a text gate's condition gets fixed while its lexicon
  stays, so sweep synonyms, shapes and the inverse (innocent) corpus, and report the class as a new
  finding even when the original id is closed.
- **A fix can buy security with correctness**: two legitimate events that must stay distinct, traced
  end to end through the rows they produce.

## v0.3.0 — portable: no project baked into the skill

The skills were written against two real repositories and carried their vocabulary: role names from
one auth matrix, paths from one API, a point-in-time report about one codebase. That makes them read
like documentation for those repos instead of a tool. This release removes the project and keeps the
method.

- **Portable reachability scale**, documented once and used everywhere: `anonymous` → `user` →
  `privileged` → `process`. Each stack gets a pattern table (.NET attributes and policies, Python
  decorators/`Depends`/Django guards, Node guards and route handlers), so a project maps its own role
  names onto the scale instead of inheriting someone else's.
- **New section: first pass in a repo you have never seen** — four questions answered from
  configuration (entry points, role ladder, what ships to the client, the project's own test command)
  before the first target is recorded.
- **Every example is neutral**: `src/api/uploads.py`, `src/Api/Controllers/UploadsController.cs`,
  `web/src/services/api.ts`, generic test names. Same for the test fixtures.
- **The point-in-time report is gone.** `TEST-REPORT.md` described one repository's audit; its lessons
  are in the CHANGELOG and the playbook, and git history keeps the original.
- CLI `--reachability` help text describes the scale instead of listing one project's roles;
  `version` is 0.3.0.
- Tests still 22, unchanged in behaviour, renamed fixtures.

The lesson worth keeping: a skill that quotes one project's names becomes unusable on the next one,
and the agent copying those names into a new ledger is the failure mode.

## v0.2.1 — Python is source too

Found while auditing a 400-file Python API: `scan --mode full` returned **92 paths and zero Python
files**. The Python support that made that audit possible existed only in
`~/.hermes/security-tools/security_matrix.py`, patched in place and never committed — so a fresh
install, another machine, or the next profile got the Python-blind version and nobody would notice
until the scope came back empty.

- **`.py`, `.pyi`, `.toml`, `.ini` in scope.** The whitelist was .NET/JS only; a Python repo was
  invisible to the scanner.
- **`SKIP_DIRS` replaces the hardcoded .NET list** and now also drops `__pycache__`, `.venv`, `venv`,
  `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `site-packages`, `dist`, `build`.
- **Test trees are skipped by default** (`tests/`, `test/`, `__tests__/`, `spec/`). They do not ship,
  so they are not attack surface, and on the reference repo they were 269 of 400 files — a scope that
  size is a scope nobody reads. `scan --include-tests` opts back in for fixture audits.
- **`alembic/versions/` counts as generated**, the Python twin of EF `Migrations/`;
  `--include-generated` re-adds it.
- **Docs and prose stop assuming .NET**: the scanner scope paragraph, the playbook's reachability
  table (FastAPI router/`Depends`/middleware/worker/CLI rows and a Python sink list: pickle, yaml,
  subprocess, zip-slip, unverified `jwt.decode`, `random` for tokens, f-string SQL, debug flags), and
  the build/test commands in the remediator and validator (pytest/ruff/mypy versus dotnet/npm).
- Tests: 17 → 20, covering Python scope, the test-tree skip and its opt-in, and the alembic rule.

Drift is the real defect this release fixes: an installed copy that diverges from the repo is a
security tool running unversioned code.

## v0.2.0 — scout, analyst, reproduce

The workflow now follows the pipeline OpenAI described for its Linux kernel sweep
(https://openai.com/index/a-thousand-fewer-paths-to-root/): pick audit targets by reachability and
security relevance, analyse only those, then reproduce before believing anything. That run chose 5,034
targets (~7% of 40M lines) for $3,426 and produced 2,308 candidates for $316,549 — the cheap step
decides the expensive one.

- **Audit targets are a first-class object.** `target-add` records a target with the paths it covers,
  the principal who can reach it, why it is security-relevant and a priority; `target-close` records
  `audited` or `dismissed` with a note. Findings take an optional `--target`, so every candidate traces
  back to the decision that sent someone to look at it.
- **The gate counts open targets.** `review --status passed` refuses while a target is open, and
  targets are part of the review digest: adding one invalidates a review recorded before it.
- **`SECURITY_MATRIX.md` opens with the target table**, so a reviewer sees what was chosen and what was
  deliberately skipped before reading a single finding.
- **Scanner skill split into two passes.** Scout (structural, cheap, no findings) and analyst (one
  target at a time, under ~3,000 lines, findings with `file:line` evidence). New
  `references/scout-playbook.md`: reachability table for an ASP.NET/Vue stack, the triggers that make a
  file a target, sizing, a worked example, and the lessons from the source run.
- **Remediator confirms by reproduction.** A candidate becomes `confirmed` only with a probe that
  exercises the path and the observed output in the note; not reproducing is a `false_positive` with
  the measured reason, and two attempts without progress is the stop rule.
- **Validator verifies the path, not the state.** Re-run the original reproduction and confirm it fails
  for the right reason, then read the patch as an attacker: bypassable, sibling variants, legitimate
  paths broken.
- Schema: `targets` table plus a nullable `findings.target_id`, migrated in place with `ALTER TABLE` so
  existing ledgers keep working.
- Tests: 17 cases, adding the target lifecycle, target-linked findings, rejection of unknown targets
  and out-of-repo paths, and the gate refusing a pass with an open target.

## v0.1.3 — a scope you can clear in one call, and the two rules that bite first

From driving the tool on a .NET 9 + Quasar service (28 changed paths in one run).

- `scope-reviewed --all`: marks every pending path of a run in one command. Clearing a 28-path scope
  was 28 invocations of a CLI with a `--path` that has to be typed exactly; a single mistyped path left
  the gate blocked with no way to see which one without reading `status`. `--path` still works, the two
  are mutually exclusive, and a second `--all` with nothing pending exits 2 instead of pretending.
- The scanner skill now states the two sequencing rules that cost a cycle in practice: **a scan
  invalidates the recorded review** (scope digest plus source hashes), and **a finding is reopened by
  any later edit to its file** — so scan after the last edit and record `fixed_pending_verification`
  after the last edit to the file, not before.
- **The installer now installs into a named profile.** A profile with its own `skills/` directory
  shadows `~/.hermes/skills`, so `install.sh` reported success while the profile kept loading the old
  copy — measured: the shared tree was 0.1.3 and the active profile still served 0.1.2. `--profile
  NAME` (or `HERMES_PROFILE`) writes both locations and prints each one; without it the behaviour is
  unchanged.
- Tests: 12 cases, adding the `--all` path (three files, one call, review passes; the second call is an
  error).

## v0.1.2 — a gate that cannot corrupt the commit it guards

- New `check` command: read-only release gate. Exit 0 when the review is valid for the current HEAD and
  the tree, 1 when not, with a one-line reason on stderr (`--json` for machines, `--quiet` for silence).
  This is the fix for D-6: the pre-commit hook used to run `status`, which rewrote `SECURITY_MATRIX.md`
  and `.security/` *during* the commit — modifying the worktree after staging is exactly how a gate
  corrupts what it is guarding.
- `status` is now read-only too, and no longer creates `.security/` on a clone that never ran a scan. The
  three documents are written only by the commands that change state.
- `install-hook.sh` installs a three-line hook that execs `check`; a missing CLI now warns and allows the
  commit instead of blocking everything (a local tool that is not installed must not stop work — the
  same rule the inventory hook follows).
- Tests: 11 cases, adding read-only assertions for `check` and `status`, the HEAD-moved block, the
  source-hash-moved block and the `--json` payload.

## v0.1.1 — fixes from the first real run

Everything here comes from the first verification run recorded in the commit history; the defect ids
match it.

### Install
- **D-1** `scripts/install.sh` replaces the README recipe. The old one could never work: Hermes does
  not export `HERMES_SKILL_DIR`, so every documented command failed with `unbound variable`, and
  `ln -sfn ~/.hermes/security-tools ~/.hermes/shared` nested a symlink inside Hermes' own
  `~/.hermes/shared` instead of creating the expected path. The installer copies the CLI to
  `~/.hermes/security-tools/` and the skills to `skills/software-development/` (overridable via
  `HERMES_SECURITY_TOOLS` / `HERMES_SKILLS_DIR`).
- The three `SKILL.md` files now call `~/.hermes/security-tools/security_matrix.py` by absolute path.
- **D-7** Skills installed under a category directory register as `software-development` instead of
  `category: null`.

### Scope accounting
- **D-2** A new `scan` marks the previous run's outstanding entries `superseded`; `pending` counts only
  rows still awaiting review. Before this, the gate deadlocked: a path listed in run 1 stayed pending
  forever, and a file dirty across two scans was counted twice.
- `scope-reviewed` now only accepts a pending entry of the run named, and says why when it refuses
  (already reviewed, superseded, or not in that run).
- **D-3** Scope covers `.ts .tsx .js .mjs .cjs .vue .sh .ps1 .sql .html` (55 more files on the
  reference repo) and skips machine-written paths — EF `Migrations/`, `*.Designer.cs`, `*.g.cs`,
  lockfiles, `node_modules`. `--include-generated` opts them back in. On the reference repo that is
  98 paths instead of 58, with 0 lockfiles and 0 migrations instead of 2 and 15.

### Correctness
- **D-5** Recording a finding that already exists is an error instead of a silent no-op that still
  wrote an event claiming a transition nobody made.
- **D-4** The hook prints one line saying *why* it blocked — no review recorded / review recorded for
  a different HEAD / last review failed / N findings and M entries open / hashes changed — plus the
  `status` command, instead of an `AssertionError` traceback. It also tolerates a relocated CLI via
  `SECURITY_MATRIX_CLI`.
- `status` gained `head`, `latest_review` and `review_applies_to_head`, which is what makes that
  message possible.

### Tests
`tests/test_smoke.py` grows from 1 to 6 cases: the original workflow, illegal transitions and
path containment, duplicate rejection with no phantom event, supersede-on-rescan, refusal to review a
superseded entry, and the scope matrix including TS/Vue and excluding generated files.

## v0.1 — prototype

Initial three-skill layout (scanner / remediator / validator) with the SQLite finding matrix, the
state machine, the generated review documents and the optional pre-commit gate.
