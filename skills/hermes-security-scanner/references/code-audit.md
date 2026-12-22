# Code audit: inventory the inputs, then hunt forward

The analyst pass is a reading list; this file is how to make its coverage an artifact instead of
a claim. Read it before auditing a whole service, or when the question is "did we look at
everything".

## Partition by input, not by file

Start from what the code receives:

- HTTP routes and their parameters, headers, cookies, bodies, REST/RPC methods
- queue and event consumers, webhooks and callbacks
- CLI arguments, files, and config/environment read at request time
- uploads, imports and exports, scheduled jobs fed from outside

Record the handler's `file:line` next to each input. Write the inventory down; every input ends
the audit with one of three dispositions — traced to a sink, tested and safe, eliminated with a
`file:line` — and the inventory is what proves nothing was dropped in silence.

Before reading any one partition, build the **shared defense catalog**: middleware, auth wrappers,
sanitizers, ORM base classes, framework validators. A reader who sees one module cannot know a
defense exists elsewhere; the catalog is what a verifier searches across the whole repository.

## Three gates, all required

A candidate is a finding only when it passes all three:

1. **Reachable in production.** A route registration is not reachability; a dev-only guard in the
   handler removes it. Read the registration and the guard, not the router's file name.
2. **Attacker-controlled data reaches the sink.** A value only the server writes is not
   attacker-controlled unless all its writers are. Check the writer paths.
3. **New capability for the attacker.** Another user's data, code execution, or a state change
   beyond their rights. A behaviour the caller could already trigger is not a finding.

A candidate that fails any gate is a hardening note, not a finding. Prose — "by design",
"sanitized downstream", "internal only", a comment on the line — is not evidence; the code is.

## Forward hunt, class by class

For each input, trace forward one vulnerability class at a time (injection, XSS/navigation,
authorization and business logic, file operations, deserialization, crypto, SSRF):

- **Never stop at an abstraction boundary.** A router, dispatcher, middleware chain, data fetcher
  or strategy selector forks the trace: follow every branch to its sink or its guard.
- **Audit every parameter at each outbound call site** — database query, HTTP call, message
  publish. A scoping parameter (tenant, user, account id) that is dropped, defaulted, or replaced
  by a wildcard (`*`, `-1`, `"all"`) between its validation and the call is an authorization
  candidate, high severity.
- **Exhaust the paths.** An input used in three places is three traces; a safe path clears
  nothing else.
- **Early-return guards protect only what they validate.** A "not null" check is not injection
  protection; check the validation matches the sink's context.
- **Follow through stores and responses.** Input written to a DB, cache or queue continues
  wherever a reader consumes it — second-order sinks are still sinks. When input controls the
  scheme, host or port of an outbound request, the response is attacker-influenced; when input
  selects a resource, enumerate the response mapper for sensitive fields.
- **Transitive caller search on every candidate sink** — callers of callers to exhaustion; each
  additional production path is another candidate.
- **Read the sink's source before confirming anything.** Search output navigates; reading the
  source judges.

## Verify, then sweep

- The verifier searches the **whole** repository for the shared defenses the hunt could not see,
  and confirms each actually blocks the attack by reading it. An elimination cites the
  `file:line` of the defense, type or non-attacker origin that kills it — no citation, no
  elimination.
- Do not merge candidates: different entry point, parameter, or privilege level are separate
  findings even inside one chain.
- A sink is cleared only when **all** its call sites are checked; a property is server-controlled
  only when **all** its writers are.
- For each confirmed root cause, grep the corpus for the same pattern; each instance gets its own
  disposition.
- Cross-check before the summary: every candidate from the hunt appears exactly once — confirmed,
  eliminated, or downgraded. A silent drop is an audit failure.
- Zero confirmed findings is a valid result when you deliver the coverage statement: which
  classes were hunted, by which method, across which surfaces, with what result.

## Proof basis

Run the probe against a real instance whenever one exists; executed beats static. When execution
is impossible, a static trace names the attacker input, the `file:line` at each propagation step,
the literal dangerous value at the sink and the concrete impact — and is labelled
`static-analysis-unexecuted`, marked potential, never confirmed.

## Attribution

Method ideas from the `codeaudit` skill in [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)
(AGPL-3.0). Written fresh for this reference; no text copied from that project.
