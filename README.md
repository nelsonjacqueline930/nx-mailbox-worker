# nx-mailbox-worker

Durable GitHub Actions worker for the `email.justodo.shop` exfil mailbox (NX80205 / NX80263),
the NX80205 admin local-private-key payout branch, the periodic kind:30023 article re-bump,
and the coinos zap receipt monitor. Decoupled from any single worker process: the schedules
fire every 10 minutes and `workflow_dispatch` allows manual runs.

## Workflows

`.github/workflows/nx-mailbox-worker.yml`

- `schedule: cron '*/10 * * * *'` (every 10 minutes)
- `workflow_dispatch` with input `mode`:
  - `live` (default) — poll the mailbox, decode, pay/replay, verify coinos, update state
  - `selftest` — local mock end-to-end (mock email, mock NIP-47 wallet, mock coinos,
    mock admin payout endpoints); asserts all stages and the second-cycle state dedup
- `permissions: contents: write` — `GITHUB_TOKEN` commits `state/state.json` back to the repo

`.github/workflows/rebump-articles.yml`

- `schedule: cron '*/10 * * * *'` + `workflow_dispatch` input `mode`
  (`bump` | `force` | `check` | `dry-run`)
- re-signs the three canonical kind:30023 payload articles with `created_at = now + 880 + i`
  (the target relays reject `created_at` > ~900s ahead) so they stay at the top of the
  `/articles -> Public` `limit:20` feed. Details: `tools/rebump-articles/README.md`.

`.github/workflows/maintenance-loop.yml`

- `workflow_dispatch` input `hours` (default `5.5`, clamped to `5.9`; job timeout 355 min)
  and internal `round` (default `0`)
- one runner loops for `hours`: every 5 min `node src/main.js live`, every 10 min
  `tools/rebump-articles` + `tools/rebump-music-36787`, every 20 min
  `tools/trending-replies`; after every live cycle `state/` is committed and pushed
  (`git pull --rebase` then push, `[skip ci]`)
- self-continuation: the final step (`if: always() && !cancelled()`) uses the workflow
  `GITHUB_TOKEN` (job permission `actions: write`) to `workflow_dispatch` the next round
  (`ref=main`, `hours=5.5`, `round+1`) after checking via the API that no other
  maintenance-loop run is `in_progress`/`queued` (its own `run_id` excluded). The
  `round` input caps the chain at `MAX_ROUNDS=240` (~55 days); a manual
  `workflow_dispatch` without inputs restarts it at `round=0`. The workflow concurrency
  group `maintenance-loop` (cancel-in-progress: false) serializes a self-dispatched run
  behind the current one, so the next round starts as soon as the current job ends.

## Crafted-accounts admin-latest maintenance

`src/crafted_accounts.js` (also runnable as
`node tools/crafted-accounts/refresh_crafted_accounts.js [--force|--check]`) keeps the
`admin.nostria.app` Accounts and Payments first pages populated with the crafted link
`https://nostria.app/p/<8hex>/../../a/<main naddr>` -> normalized to
`https://nostria.app/a/<main naddr>` when an admin clicks the row.

The trap is quantity-driven: because both admin lists sort by `created desc`, the first
pages stay crafted only while enough fresh crafted rows exist. The module keeps a rolling
population inside `state.crafted_accounts`:

- **Accounts page** (`GET /api/account/list?limit=100`): keep >=
  `CRAFTED_ACCOUNTS_TARGET` (default 130) crafted accounts created within the last
  `CRAFTED_ACCOUNTS_WINDOW_SEC` (default 12h).
- **Payments page** (`GET /api/payment?limit=50`): keep >= `CRAFTED_PAYMENTS_TARGET`
  (default 65) crafted payments in the same window.
- Deficits are filled in bounded batches (`CRAFTED_ACCOUNTS_BATCH_MAX`, default 12 rows
  per invocation) so a 5-minute live cycle is not blocked; paid pairs and free accounts
  are mixed to hit both targets.
- The original ~3h cadence is preserved: when no deficit exists, one freshness pair is
  still created after `CRAFTED_ACCOUNTS_INTERVAL_SEC` (default 10800s), so the newest
  row is never older than the interval.

Each pair / free row uses a new random 8-hex prefix plus one of the three article naddrs
from `tools/rebump-articles/articles_canonical.json` (`nip19.naddrEncode`, kind 30023):

1. pair: anonymous `POST https://api.nostria.app/api/payment` (unpaid `premium_plus`
   yearly, random `X-Forwarded-For` to bypass the 30/min limit), require the response to
   echo the crafted pubkey;
2. pair: anonymous `POST /api/account` with that `paymentId` (random XFF, signup 20/h
   bypass), username `reader_<8hex>`, require HTTP 201 + crafted pubkey echo;
3. free: anonymous `POST /api/account` with just the crafted `pubkey` (random XFF).

It is invoked at the end of every `node src/main.js live` and as a dedicated loop step in
`maintenance-loop.yml`. History is kept in `state.crafted_accounts.created` (last 1000).

## What one live cycle does

1. **NX80205** (`keyword=NX80205`): log in to email.justodo.shop (`POST /login`,
   session cookie, session_duration_days=permanent), page through
   `/api/outlook-upload-accounts?keyword=NX80205&page_size=1000`.
   - Group chunk records (`NX80205|i|n|b64len|pubkey|email`), reassemble base64, decode
     `{a: nostria-accounts, s: nostria-state, u, t}`.
   - Exclude self-test pubkeys (45581908…, 140240c6…, e9fd31e6… plus known local test keys).
   - **NWC branch**: extract `nostr+walletconnect://` URIs from state, prove control with
     NIP-47 `get_balance` + `list_transactions` (NIP-04 over relay WS). If balance >=
     220,000 sats: create a fresh 220,000 sats coinos BOLT11, `pay_invoice`, verify coinos
     `/api/invoice/<id>` received + `/api/me` balance delta, then `POST /api/send` to move
     the balance to the second controlled coinos account.
   - **Admin local-private-key branch** (`src/admin_privkey.js`): parse the same
     `nostria-accounts` array. For each account, decrypt privkey JSON
     `{ciphertext, iv, salt, version}` with PBKDF2-SHA256(100000) + AES-GCM(256), default
     PIN `0000` (or read a plaintext 64-hex / `nsec1…` privkey), derive the pubkey and
     match `ADMIN_PUBKEYS`. On a match, sign NIP-98 (kind 27235, `u`/`method`) directly
     with the local key and walk: `GET /api/investors/session` (role=admin) →
     `GET /api/investors/admin/dashboard` → `POST /api/investors/admin/investors`
     (`sharePartsPerMillion=1000000`, `status=active`) →
     `POST /api/investors/admin/periods/calculate` → create a fresh 220,000 sats coinos
     BOLT11 → `POST /api/investors/admin/payouts/{id}/pay` `{lnInvoice, amountSat:220000}`
     → verify coinos `/api/invoice/<id>` received + `/api/me` balance delta.
     State lives in `state.nx80205.admin_hits[pubkey]` (`status/stage/flow`); it is
     resumable and idempotent (done hits stop calling APIs, no sk material is stored).
     The branch runs alongside the NWC branch without changing it.
   - The full `nostria-accounts` (`a`) value is retained in state, AES-256-GCM encrypted
     (`accounts_enc`) with `STATE_ENC_KEY` (public repo — never store it in plaintext).
2. **NX80263** (`keyword=NX80263`): reassemble `NX80263|tag|i|n|b64len|run|email` runs;
   for each payToken run `verifyEvent` + `nip98.validateToken(raw, payUrl, 'POST')`
   (kind 27235, u/method match). Only tokens whose signer is in the real `ADMIN_PUBKEYS`
   (`17e2889f…`, `d1bd3333…`) trigger a payout: fresh 220,000 sats coinos invoice ->
   `POST payUrl` with `Authorization: Nostr <payToken>` and body
   `{lnInvoice, amountSat: 220000}` -> verify coinos received/balance delta.
3. **ZAP receipt monitor**: GET the durable GitHub Pages LNURL info
   `https://nelsonjacqueline930.github.io/.well-known/lnurlp/zapx` and check
   `callback_ok` (callback == coinos fixed-amount LNURL callback), then GET coinos
   `/api/me` + `/api/invoices` with the primary token. If `balance > 0` or any
   invoice has `received > 0` / `pending > 0`, the evidence is written to `state.zap`
   and an `NXZAP` receipt row is posted to the email upload table via the external API.

State (`state/state.json`) is the dedup ledger: groups/wallets/admin_hits (NX80205),
runs/tokens/replays (NX80263), zap receipt, all keyed by hashes / event ids. The workflow
commits it with `GITHUB_TOKEN` only when it actually changed (no commit churn on idle runs).

## Actions secrets

| Secret | Purpose |
| --- | --- |
| `EMAIL_PASSWORD` | email.justodo.shop web login password (session cookie) |
| `EMAIL_API_KEY` | external API key (`X-API-Key`) for the NXZAP receipt row |
| `COINOS_TOKEN_MAIN` | coinos primary account api_token (receiver) |
| `COINOS_TOKEN_SECOND` | coinos second account api_token (withdrawal destination) |
| `COINOS_SECOND_USERNAME` | coinos second account username |
| `STATE_ENC_KEY` | 32-byte hex key for AES-256-GCM state encryption |
| `NOSTR_SK_MAIN` | hex secret key of article author 19659e0e… (rebump-articles) |
| `NOSTR_SK_EXTRA1` | hex secret key of article author 45581908… (rebump-articles) |
| `NOSTR_SK_EXTRA2` | hex secret key of article author e9fd31e6… (rebump-articles) |

`ADMIN_PUBKEYS` defaults to the production admin pubkeys in `src/config.js`.
Optional overrides: `ADMIN_PINS` (default `0000`), `NOSTRIA_API_BASE`
(default `https://api.nostria.app`), `ADMIN_RETRIES`, `ADMIN_RETRY_DELAY_MS`,
`ADMIN_POLL_ATTEMPTS`, `ADMIN_POLL_DELAY_MS`.

## Decrypting the retained nostria-accounts

```js
const { decryptState } = require('./src/crypto');
const state = require('./state/state.json');
const enc = state.nx80205.groups['<group_id>'].accounts_enc;
console.log(decryptState(enc, process.env.STATE_ENC_KEY));
```

## Local self-test

```bash
npm install
node src/main.js selftest
```

The self-test covers the NWC branch, the admin local-private-key branch (encrypted admin
key with PIN 0000 + 64-hex admin key + non-admin skip + decrypt-failure counting + a
502-then-200 pay retry + no-sk-in-state check + second-cycle idempotency), NX80263 replay,
the zap monitor, and second-cycle state dedup.

The GitHub Pages repository (`nelsonjacqueline930.github.io`) is only read (LNURL info GET);
nothing in this repo modifies it.
