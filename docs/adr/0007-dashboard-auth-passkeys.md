# ADR 0007: Dashboard sign-in and step-up with our own passkeys (amends D36)

**Status:** Accepted, 2026-12-05

## Context
D36 picked WorkOS AuthKit for sign-in, with our own step-up check on top. Building L3 showed
two problems:
- The step-up is the control that matters. Each approval and each policy change needs a
  fresh passkey check bound to that exact action (D34). WorkOS doesn't do that, so we would
  run WebAuthn ourselves anyway, next to a second identity system.
- Sign-in through a third party adds a party that can, in effect, log in as our clients'
  approvers. For a compliance co-signer that is a large trust cost for a small saving.

## Decision
1. **Passkeys only**, via `@simplewebauthn/server` (pinned, no install scripts). No
   passwords, no TOTP, no email codes. User verification is required; credentials are
   discoverable; attestation is "none".
2. **Invitation only.** The operator CLI creates the first admin's single-use link (72h);
   admins invite the rest from the dashboard (itself a step-up action). Every member hears
   about every invitation, plus the security contact.
3. **Sessions**: a random token in a `__Host-session` cookie (HttpOnly, Secure, SameSite=Strict);
   the database stores only its SHA-256. 30 min idle, 12h absolute. Removing a member ends
   their sessions, passkeys and invitations at once.
4. **Step-up bound to the action** (D56). The challenge is
   `base64url(sha256(canonicalize(action) + nonce))`. It is single use and lasts 2 minutes.
   On the second request the server rebuilds the action from the form and refuses any
   difference. The assertion (client data, authenticator data, signature) goes into the
   audit log, so it can be checked later against the member's public key without trusting us.
5. **Checks before the prompt.** Anything that would fail anyway (bad input, too-new member,
   a change already pending) is refused before the passkey prompt, and checked again under
   the tenant lock when the action runs.

## Consequences
- We own the WebAuthn code paths. They are covered by unit tests with a software
  authenticator, red-team tests (replayed, cross-tenant and swapped challenges; session
  fixation; CSRF), and browser tests in Chromium with a virtual authenticator.
- Account recovery is "an admin re-invites you". There is no self-service recovery, so a
  single-admin tenant that loses every passkey needs the operator. That is acceptable for
  v1 and matches the security contact requirement (D28).
- The relying-party ID is the dashboard's host name. Moving the dashboard to another domain
  means every member registers a new passkey.
- Still to do before hosting: rate limits on the sign-in endpoints.
