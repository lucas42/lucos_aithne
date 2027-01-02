# Runbook: responding to a compromised credential

**Audience:** the operator with admin access to `lucos_aithne` (currently lucas42 only in
production).

**Three scenarios — pick the right one.** The response differs significantly:

| Scenario | What's compromised | Effect |
|---|---|---|
| **A** | An agent `client_secret` (machine key) | Attacker can mint tokens as that agent |
| **B** | The signing key material (`SIGNING_KEK` or the SQLite DB) | Attacker can forge tokens as *anyone* |
| **C** | A person's device, passkey or session cookie | Attacker can act as that person |

Scenario B is more severe. Do not conflate them — the remediation that helps in B
(rotating the signing key) is actively harmful in A.

---

## Signing out, and sessions which apps keep

Signing out is not an incident response tool: it only ends the session in the browser you use it from.

| Action | Ends | Leaves running |
|---|---|---|
| Sign out on aithne | That browser's IdP session and `aithne_session` cookie | IdP sessions in other browsers; any copy of an `aithne_session` token, until it expires (up to 15 minutes); app sessions |
| Sign out of lucos_locations or lucos_campaigns | That browser's app cookie | The aithne session, so the app can be signed back into without a passkey; any copy of the app cookie |

Most apps check the aithne token on every request, so the windows in this runbook (≤20 minutes) apply to them. These keep their **own** session, which revoking anything in aithne does not end:

| App | Session lasts | How to end it |
|---|---|---|
| lucos_locations | 168 hours from sign-in (oauth2-proxy's default, lucas42/lucos_locations#122) | Rotate its `OAUTH2_PROXY_COOKIE_SECRET` |
| lucos_campaigns | 168 hours from sign-in | Rotate its `OAUTH2_PROXY_COOKIE_SECRET` |
| lucos_worlds | Until 120 minutes without use (BookStack's default); no upper limit while in use | Delete its session files |

Each of these ends **everyone's** sessions on that app. Do them **at least 20 minutes after** revoking in aithne, otherwise a token issued beforehand can start a new app session.

**lucos_locations and lucos_campaigns:** set a new value for each in lucos_creds `production` (lucas42 only), then redeploy. A container restart doesn't pick up the new value. `openssl rand -hex 16` makes a suitable one.

**lucos_worlds:** on its host:

```sh
docker exec lucos_worlds_web find /config/www/framework/sessions -type f ! -name .gitignore -delete
```

BookStack API tokens are separate and survive this. Check the person's user page in BookStack (Settings → Users) and delete any you don't recognise.

---

## Scenario A — Compromised `client_secret`

### What's happening

An attacker holding the raw `client_secret` can call `POST /oauth2/token` with the
agent's slug as `client_id` to mint fresh short-lived JWTs. If they keep minting, they
have continuous access to whatever scopes the agent holds. A captured JWT (e.g. found in
a log) gives at most 15 minutes; a captured *secret* is indefinite until revoked.

### Step 1 — Revoke the credential and grant immediately

Both can be done via the admin UI or the API. Do step 1 before anything else.

**Via the admin UI** (if you have a browser session):

1. Go to `/admin/agents?slug=<agent-slug>`.
2. In the **Machine Keys** table, click **Revoke** next to the compromised key. Note the
   credential ID (e.g. `abc123…`) from the table — you may need it for audit.
3. In the **Grants** table, click **Revoke** next to each active grant for this agent.

**Via the API** (if you have a JWT with `aithne:admin` scope):

```sh
# Revoke the machine_key credential:
curl -s -X DELETE https://aithne.l42.eu/admin/machine-keys/<credential_id> \
     -H "Authorization: Bearer <your-admin-jwt>"

# Revoke each active grant for this agent:
curl -s -X DELETE https://aithne.l42.eu/admin/grants/<grant_id> \
     -H "Authorization: Bearer <your-admin-jwt>"
```

To list credential and grant IDs if you don't have them:

```sh
# Resolve the agent's principal_id:
curl -s https://aithne.l42.eu/admin/agents \
     -H "Authorization: Bearer <your-admin-jwt>" \
  | jq '.[] | select(.slug=="<agent-slug>")'

# List machine keys (all, including revoked):
curl -s https://aithne.l42.eu/admin/agents?slug=<agent-slug> \
     ...
# (Easier to use the UI page /admin/agents?slug=<agent-slug> to read the IDs.)
```

### Step 2 — Understand the effective lockout window

After step 1, **the attacker cannot mint any new tokens**. However, any JWT already
minted before the revocation remains cryptographically valid:

- Up to **15 minutes** from when it was minted (the `DefaultSessionTTL`).
- Consumers cache the JWKS for up to **5 minutes**, so verification continues even after
  the token has technically expired on some consumer clocks.

**Worst-case effective window: ≤20 minutes from the time you revoke.** If the agent held a scope for one of the apps which keep their own session (above), end that app's sessions too.

This is a fundamental property of the stateless JWT design (no per-request callback to
aithne) and cannot be shortened in scenario A. Downstream services cannot be notified;
they will naturally stop accepting the old tokens once the TTLs expire.

If 20 minutes is unacceptable for a specific incident, escalate — the only way to
shorten the window would be to temporarily bypass JWKS caching in every affected
consumer, which is an out-of-band intervention.

### ⚠ Do NOT rotate the signing key

It is tempting to reach for `POST /admin/rotate-signing-key` to "invalidate everything
immediately." **This does not help in scenario A and causes collateral damage:**

1. After rotation, `ListVerificationKeys()` still returns the *old* key for **30 minutes**
   (the `VerificationWindow`), so the attacker's existing tokens remain verifiable anyway.
2. Consumer JWKS caches add another 5 minutes on top.
3. Meanwhile, every human session and every other agent's token is immediately
   invalidated — all agents must re-mint, all users must log in again.

Signing-key rotation does not shorten the revocation window in scenario A. It only
expands the blast radius.

(Signing-key rotation IS appropriate in scenario B — see below.)

### Step 3 — Provision a replacement credential (when ready to restore access)

After the incident is contained and you're confident the compromise is understood:

1. In the admin UI (`/admin/agents?slug=<agent-slug>`), click **Provision new key**.
   Or via API: `POST /admin/machine-keys` with `{ "agent_slug": "<agent-slug>" }`.
2. Copy the `client_secret` from the response — **it is shown exactly once**.
3. Store it in `lucos_creds` under `lucos_agent / development` (or `production`) as
   `LUCOS_<PERSONA_UPPER>_AITHNE_CLIENT_SECRET`.
4. Re-grant the required scopes via `/admin/grants`.
5. Redeploy the agent so it picks up the new secret from creds.

---

## Scenario B — Compromised signing key material

### What's happening

If an attacker obtains the raw EC private key from the SQLite store (e.g. via DB
exfiltration) **or** the `SIGNING_KEK` (AES-256-GCM key-encryption key stored as an env
var), they can decrypt stored private keys and forge arbitrary JWTs as any principal with
any scope. This is the most severe compromise scenario.

### Step 1 — Rotate the signing key immediately

```sh
curl -s -X POST https://aithne.l42.eu/admin/rotate-signing-key \
     -H "Authorization: Bearer <your-admin-jwt>"
```

This generates a new EC key-pair and retires the compromised key. **New forgeries are
immediately impossible** — the old key can no longer sign tokens.

However, the old key remains in the JWKS verification endpoint for **30 minutes** (the
`VerificationWindow`), so any tokens already forged with the compromised key remain
verifiable for up to ≤35 minutes. Nothing can be done about those within that window.

> **⚠ The ≤35-min bound assumes every consumer can refetch the JWKS.** It is the
> `VerificationWindow` (30 min) plus the consumer JWKS cache TTL (5 min) — and that
> second term only holds if the consumer actually completes a fresh JWKS fetch after the
> window elapses. Consumers that implement **serve-last-known-good** resilience (per
> [local-verification-contract.md](../local-verification-contract.md) §"Serve
> last-known-good on a failed refresh") deliberately keep verifying against their
> **last-known-good key set** whenever a JWKS refresh fails — and a post-rotation forgery
> reuses the *old* `kid` the consumer already holds, so nothing forces that consumer to
> refresh. A serve-stale consumer that cannot reach the JWKS endpoint (a DNS/network
> partition specific to that one consumer — **not** necessarily a full aithne outage) will
> therefore keep accepting old-key forgeries **for as long as the reachability problem
> persists — unbounded, not ≤35 min.** Step 3 below closes this. The consumer that gates
> the highest-value scope (`lucos_creds`, which gates `creds:admin`) is the one to verify
> first.

### Step 2 — Re-key the SIGNING_KEK

The SIGNING_KEK is the AES-256-GCM key that wraps the EC signing private keys stored in
SQLite. Simply updating `SIGNING_KEK` in lucos_creds and redeploying is **not safe** — on
startup, aithne would attempt to decrypt the stored keys with the new KEK, fail (the keys
are still wrapped with the old KEK), and crash.

The `--rekey` subcommand handles this safely: it re-wraps all stored signing keys in place,
so the database is consistent with the new KEK before the service is restarted.

**Stop the service before running `--rekey`.** A running container holds the old KEK in
memory; a concurrent key rotation during re-keying would race on the SQLite write.

```sh
# 1. Generate a new high-entropy KEK value.
NEW_KEK=$(openssl rand -base64 32)

# 2. Stop the aithne container.
docker stop lucos_aithne

# 3. Run --rekey against the live database volume.
#    Pass the raw KEK values — NOT the quoted form from the .env file.
docker run --rm \
  -v lucos_aithne_credential_store:/data \
  -e SIGNING_KEK=<current-kek-value> \
  -e NEW_SIGNING_KEK="$NEW_KEK" \
  lucas42/lucos_aithne:latest /lucos_aithne --rekey

# 4. If --rekey exits 0: update SIGNING_KEK in lucos_creds to $NEW_KEK.
#    (Only lucas42 can write to the production environment.)

# 5. Redeploy the service so it picks up the new KEK from lucos_creds.
#    (docker start reuses the old baked-in env — redeploy is required.)
```

`--rekey` is atomic: if any key cannot be decrypted with the old KEK, it aborts before
writing anything. If it exits 0, all signing key BLOBs have been re-wrapped and validated
under the new KEK.

> **Note:** `--rekey` uses SHA-256 key derivation on both the old and new KEK values
> (the scheme introduced in lucas42/lucos_aithne#244). The one-time upgrade from the legacy
> raw-bytes scheme is handled by a separate `--migrate-kek` subcommand. For the full
> procedure covering both subcommands, see `docs/runbooks/rotate-or-migrate-signing-kek.md`.

### Step 3 — Force serve-stale consumers to drop the compromised key

The ≤35-min bound (Step 1) only holds for a consumer that completes a fresh JWKS fetch
after the 30-min `VerificationWindow` elapses. A **serve-stale** consumer that cannot
reach the JWKS endpoint keeps verifying old-key forgeries indefinitely (see the warning
under Step 1). You must confirm each serve-stale consumer has dropped the old key before
you treat the incident's forgery window as closed.

**Serve-stale consumers to check** — every consumer implementing the serve-last-known-good
contract. As of this writing:

Names below are the **container names** (`container_name:` in each service's
`docker-compose.yml`), not the repo names — several repos ship the JWKS-verifying
service as a distinct container.

| Container | What it gates | Verify order |
|---|---|---|
| `lucos_creds_ui` | `creds:admin` — access to **every** stored secret. (NB: the bare `lucos_creds` container is the Go backend and is **not** a JWKS consumer — restarting it does nothing.) | **First** |
| `lucos_arachne_mcp` | knowledge-graph `/mcp` | |
| `lucos_arachne_explore` | knowledge-graph `/explore` | |
| `lucos_media_seinn` | media playback session | |
| `lucos_loganne` | event stream | |
| `lucos_notes` | notes | |

> Treat this list as "every consumer that implements the contract's serve-last-known-good
> section" — if a new consumer has adopted it since this runbook was written, include it.

**Wait ~35 min after the rotation in Step 1** (the 30-min `VerificationWindow` plus a few
minutes' safety margin — a restart even slightly early re-fetches the still-served old key
and is a silent no-op, per the timing note below), so aithne is no longer serving the old
key in its JWKS. Then force each consumer to re-fetch — the simplest always-safe action is
to redeploy/restart it:

```sh
# For each serve-stale consumer, on its host — creds first:
docker restart lucos_creds_ui        # NOT lucos_creds (that's the Go backend)
docker restart lucos_arachne_mcp
docker restart lucos_arachne_explore
docker restart lucos_media_seinn
docker restart lucos_loganne
docker restart lucos_notes
```

**Timing matters.** A restart *during* the 30-min window re-fetches a JWKS that still
contains the old key, so it does **not** close the window — wait until the window has
elapsed, or restart again afterwards. A healthy consumer that comes back up **after** the
window has fetched a JWKS containing only the new key, and will reject old-key forgeries
from that point.

**If a consumer genuinely cannot reach the JWKS endpoint**, a cold-start restart leaves it
with an empty key cache, so it **fails closed and rejects all tokens** (forgeries included)
until reachability is restored — safe against the forgery, at the cost of that consumer's
availability. Either way, no consumer is left indefinitely trusting the compromised key.
Confirm each consumer is healthy in `lucos_monitoring` after restarting.

### Step 4 — Audit for forged tokens

After the JWKS cache TTL has elapsed (~35 minutes) **and Step 3 is complete for every
serve-stale consumer**, all old-key tokens are rejected everywhere. Review logs for any
unusual activity from the exposure window — unexpected scopes, access patterns
inconsistent with the identified agent slugs, etc. For any serve-stale consumer that was
unreachable during the incident, extend the audit window to cover the full period it was
unable to refresh.

---

---

## Scenario C — Cut a person off (lost or stolen device, copied cookie, compromised passkey)

### What's happening

Someone may be able to act as a human user: they have the device holding their passkey,
or a copy of their session cookies. A passkey allows new logins at `/auth/login`. An IdP
session (up to 72 hours) allows new access tokens from `/auth/remint` for as long as the
person has an active passkey.

Do the steps in order. Skip step 3 if the passkey itself is fine (e.g. only a cookie was
copied).

### Before you start

You need an `aithne:admin` token. Sign in to aithne on a device you trust, copy the value
of the `aithne_session` cookie from the browser's developer tools, then:

```sh
TOKEN='<cookie value>'   # lasts 15 minutes; copy a fresh one if you get a 401
```

**If the lost device held your own passkey and there is no other admin:** you can't sign
in, so first re-enrol on a new device using
[bootstrap-first-admin.md](bootstrap-first-admin.md) (`--bootstrap-invite`, which needs
host access and `BOOTSTRAP_ADMIN_CONTACT_ID`). That replaces the old passkey and ends your
IdP sessions. **Skip steps 1 to 3** (steps 2 and 3 would remove your own admin grant or your
new passkey), and carry on from step 4.

Find the person's principal ID from their lucos_contacts ID:

```sh
curl -s https://aithne.l42.eu/admin/human-principals -H "Authorization: Bearer $TOKEN"
# [{"contact_id":"…","principal_id":"…"}, …]
PRINCIPAL='<principal_id>'
```

### Step 1 — Revoke their IdP sessions

```sh
curl -s -X DELETE "https://aithne.l42.eu/admin/principals/$PRINCIPAL/idp-sessions" \
     -H "Authorization: Bearer $TOKEN"
# {"revoked":N}
```

`/auth/remint` now returns 401 for those sessions. This signs them out on **all** their
devices.

### Step 2 — Revoke scope grants, if they shouldn't get access back yet

```sh
curl -s "https://aithne.l42.eu/admin/grants?principal_id=$PRINCIPAL&environment=production" \
     -H "Authorization: Bearer $TOKEN"
# For each "id" returned:
curl -s -X DELETE https://aithne.l42.eu/admin/grants/<grant-id> -H "Authorization: Bearer $TOKEN"
```

### Step 3 — Revoke the passkey

There is no endpoint which lists passkeys, so read the ID from the database, on aithne's
host:

```sh
docker run --rm -v lucos_aithne_credential_store:/data:ro alpine sh -c \
  "apk add -q sqlite && sqlite3 /data/aithne.db \"SELECT id, label, created_at FROM credentials WHERE principal_id='<principal_id>' AND type='webauthn' AND revoked_at IS NULL\""
```

Then revoke it. Despite its name, this endpoint revokes any credential:

```sh
curl -s -o /dev/null -w "%{http_code}\n" -X DELETE \
     https://aithne.l42.eu/admin/machine-keys/<credential-id> -H "Authorization: Bearer $TOKEN"
# 204
```

Issuing a new invite and enrolling with it (step 6) also removes the old passkey, but
only once someone has completed it. That also ends their aithne IdP sessions, though not
sessions kept by apps. Don't skip step 1: until they enrol, nothing has ended them.

**Then run step 1 again**, to end any session started between steps 1 and 3.

### Step 4 — Wait 20 minutes

Any access token (`aithne_session`) already issued stays valid for up to **15 minutes**,
and consumer JWKS caches add up to **5 minutes**. This is a property of the stateless
token design.

### Step 5 — End app sessions

See [Signing out, and sessions which apps keep](#signing-out-and-sessions-which-apps-keep).

A lost phone may hold credentials which aithne knows nothing about, such as its OwnTracks
publishing password. This runbook doesn't cover those.

**If the person was an admin**, their token could have been used until step 4 finished:
check for grants, invites and machine keys you don't recognise.

### Step 6 — Restore access (when ready)

1. Issue a re-enrolment invite via the admin UI (`/admin/invites`).
2. The user completes `/enrol` on the new device, which replaces the old passkey.
3. Re-grant any scopes removed in step 2.
4. Verify the user can log in via `/auth/login`.

---

## Summary table

| Action | Scenario A: agent secret | Scenario B: signing key | Scenario C: human passkey |
|---|---|---|---|
| Revoke machine_key credential | ✅ Do first | No effect | — |
| Revoke WebAuthn credential | — | No effect | ✅ Step 3 |
| **Revoke IdP sessions** | — | — | **✅ Do first (step 1)** |
| Revoke scope grants | ✅ Do first | Partial | Optional |
| `POST /admin/rotate-signing-key` | ❌ Do NOT | ✅ Do first | ❌ Do NOT |
| Effective window before full lockout (apps with their own session excepted, see above) | ≤20 min | ≤35 min for reachable consumers; **unbounded for a serve-stale consumer that can't refresh** until Step 3 forces it | ≤20 min |
| New tokens minted after remediation | Immediately blocked | Immediately blocked | Immediately blocked |

The two-layer model after ADR-0003: for human principals, revoking the passkey credential
closes the direct login path and stops re-mints, but the IdP session (up to 72 h) is not
itself revoked until the person enrols a new passkey, which ends it. **Always revoke IdP
sessions as part of a human credential compromise response.**

---

## See also

- [local-verification-contract.md](../local-verification-contract.md) — the consumer
  verification contract, including the eventually-consistent revocation model.
- [bootstrap-first-admin.md](bootstrap-first-admin.md) — break-glass for total admin
  lockout (relevant if the compromise also locked out all admins).
- lucas42/lucos_aithne#162 — the issue that identified this runbook gap.
- lucas42/lucos_aithne#151 — the issue that introduced the `--rekey` subcommand.
- lucas42/lucos_aithne#181 — the issue that added the IdP session + re-mint endpoint.
- lucas42/lucos_aithne#306 — the issue that added Scenario B Step 3 (serve-stale
  consumers exceeding the ≤35-min bound).
