# Authorization differential: one request, every identity

Reading the guard tells you what it looks like. Replaying tells you what it does. Broken access
control — IDOR/BOLA (sideways: same role, other owner) and BFLA/vertical escalation (upwards: lower
role on a privileged route) — is the class where reading is weakest, because the guard is usually
present and usually *almost* right: one endpoint missing it, one predicate reading a field the client
can set, one `if` that checks the verb and not the row.

The deterministic move is a matrix: hold the request still and vary the identity.

## The matrix

1. Pick a request a **legitimate low-privileged caller** can make against **its own** resource: a
   view, an update, an export, a download. Capture it exactly — method, path, headers, body, query.
2. Replay that request **unchanged, apart from the credentials**, as each identity:
   - `anonymous` — no cookie, no token;
   - `user A` — the owner (the baseline that must work);
   - `user B` — same role, different owner or tenant (this is the horizontal half);
   - `privileged` — an admin-shaped account (optional; for reading the reference answer).
3. For a vertical check, take a `privileged`-only route and replay it as `anonymous` and `user A`.
4. Compare the three things that matter: **status**, **body shape**, and **whose row comes back**.
   Diff the replay with the baseline so only the credentials differ.

| What comes back | Reading |
| --- | --- |
| `200` with the other owner's row | broken access control — a proven differential; record both requests and both ids |
| `200` with an empty or soft-failure body | may be a UI shape; confirm whether the write or read actually happened in the store, not in the response |
| `403` for `user A` on a `privileged` route | correct; not a finding |
| `404` where the resource exists | acceptable if it hides existence; distinguish from `403` that confirms it |
| `401` for `anonymous`, `200` for `user A` | the normal case — the guard works |
| same row id returned for A and B | the exception, in the query or in the serializer |

A finding needs the **two identities' outcomes side by side**. "The endpoint has no `[Authorize]`" is
a lead from reading; the replay is the evidence.

## What makes the replay valid

- **Both identities are real and fully onboarded.** A half-provisioned account hits a different
  branch and proves nothing about the other.
- **Send the whole credential jar** per identity (cookies, bearer, tenant header if the app needs one).
  A stale CSRF token turns a broken guard into a `400` and hides the finding.
- **Use a throwaway resource.** The replay is a write; do not point it at data you want to keep.
- **One variable.** Same URL, same payload, same headers except authorization. If you also change the
  body, you are testing validation, not access control.

## What the matrix cannot prove

- **Rate limits and lockouts** — those need the same identity repeated, not different ones.
- **Timing** — a latency gap is a signal to reopen the dimension as `testing`, not a verdict.
- **Out-of-band effects** — an email or a webhook fired by the request is a signal; the differential
  in the store is the proof.
- **Token lifetime** — expiry, refresh rotation and logout invalidation are their own dimensions.

## Auth-surface dimensions: mark N/A when the surface is absent

Infer the surface from the routes the app actually exposes, then require only the dimensions that
surface makes testable. A missing surface is `N/A` with the reason, not a silent skip.

| Dimension | Probe | N/A when |
| --- | --- | --- |
| login baseline | wrong password, unknown user — same message and timing | no login route |
| auth bypass | path tricks, method override, alternate headers, trailing-slash and case variants | single public route only |
| session identity | replay a session cookie issued to A while presenting B's identity | stateless tokens only |
| session fixation | pre-set the session cookie, log in, check whether the id changed | no cookie session |
| logout invalidation | replay the old session/token after logout | no logout route |
| token identity | change the subject claim, re-sign with a key you hold | no tokens |
| token expiry | use a token after its `exp` | no tokens |
| refresh token | reuse the old refresh after rotation; check the family is revoked | no refresh flow |
| password reset | reuse, expiry, host-header poisoning of the reset link | no reset flow |
| MFA / OTP | skip step, replay a used code, brute-force window | no MFA route |
| registration | mass-assign a role or a verified flag in the signup body | no self-service signup |
| failed-login rate limit | N attempts, same account and same IP | no login route |
| cookie controls | `HttpOnly`, `Secure`, `SameSite` on the auth cookie | no cookie session |

Disposition each dimension as `tested` with the request that proved it, or `N/A` with the surface
that is missing. Silence is neither.

## Record it

- Two commands, two statuses, two owners — attach as `--evidence` on the finding.
- Say the proof class: a **differential** (same request, two identities, or before/after the fix) is
  proof; a timing, an out-of-band callback or a unit test that asserts the response instead of the
  row is a **signal** to reopen the work as `testing`, not to sign.
