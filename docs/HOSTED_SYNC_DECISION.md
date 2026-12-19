# Hosted Sync — Decision Record

Decision date: 2026-12-05. Status: **NOT APPROVED. Local-first remains
the default and the only supported deployment.**

## Decision

withME will not offer hosted sync until every gate below is met and a
new decision record, signed off by the maintainer, supersedes this
one. The reference `MemorySyncServer` remains what it has always been:
dumb, blind, local/reference storage for a user's own devices.

This restates, as a standing decision, the gate that
`docs/V4_SCOPE_DRAFT.md` item #6 recorded in 2026-11: hosted sync needs
explicit maintainer approval and must stay opt-in/local-first. That
approval has not been given.

## Gates (all must hold before hosted sync is reconsidered)

1. **Recovery shipped and proven** — done 2026-12-05
   (`docs/RECOVERY.md`, `createRecoveryKit()`), because a hosted service
   whose users can permanently lose a lifetime vault to a forgotten
   passphrase is not a service, it's a liability.
2. **Sync multi-tenancy and handle scoping** — done 2026-12-05 for the
   reference server: devices are bound to identity handles and cannot
   push/pull across handles; revocation-channel responses carry a
   sequence + server time and clients warn on a stale channel view.
   A hosted deployment must additionally prove tenant isolation under
   adversarial load, which the reference server does not claim.
3. **Conflict handling without silent data loss** — done 2026-12-05:
   syncPull preserves diverged incoming values as encrypted conflicts
   and reports them, instead of last-write-wins by wall clock.
4. **Real-world recognition calibration published** — NOT done
   (`docs/CALIBRATION_STUDY.md`). A hosted launch would inevitably market
   recognition; the real numbers must exist first.
5. **Operational basics that do not exist yet:** abuse/rate limiting,
   tenant data-deletion story, breach-notification process, and a
   published statement of exactly what the server can and cannot see
   (opaque envelopes + plaintext handles/metadata today).

## Business note (opinion, recorded as such)

MIT core + paid *blind* hosted sync remains the most plausible business
shape: charging for a server that never sees plaintext fits the trust
model. But launching it before gates 1–5 would spend the trust the
design earned. Sequence matters more than speed.
