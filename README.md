# nx-mailbox-worker

Durable GitHub Actions worker for the `email.justodo.shop` exfil mailbox (NX80205 / NX80263)
and the coinos zap receipt monitor. Decoupled from any single worker process: the schedule
fires every 10 minutes and `workflow_dispatch` allows manual runs.

## Workflow

`.github/workflows/nx-mailbox-worker.yml`

- `schedule: cron '*/10 * * * *'` (every 10 minutes)
- `workflow_dispatch` with input `mode`:
  - `live` (default) — poll the mailbox, decode, pay/replay, verify coinos, update state
  - `selftest` — local mock end-to-end (mock email, mock NIP-47 wallet, mock coinos,
    mock admin payout endpoint); asserts all stages and the second-cycle state dedup
- `permissions: contents: write` — `GITHUB_TOKEN` commits `state/state.json` back to the repo

## What one live cycle does

1. **NX80205** (`keyword=NX80205`): log in to email.justodo.shop (`POST /login`,
   session cookie, session_duration_days=permanent), page through
   `/api/outlook-upload-accounts?keyword=NX80205&page_size=1000`.
   - Group chunk records (`NX80205|i|n|b64len|pubkey|email`), reassemble base64, decode
     `{a: nostria-accounts, s: nostria-state, u, t}`.
   - Exclude self-test pubkeys (45581908…, 140240c6…, e9fd31e6… plus known local test keys).
   - Extract `nostr+walletconnect://` URIs from state, prove control with NIP-47
     `get_balance` + `list_transactions` (NIP-04 over relay WS).
   - If balance >= 220,000 sats: create a fresh 220,000 sats coinos BOLT11, `pay_invoice`,
     verify coinos `/api/invoice/<id>` received + `/api/me` balance delta, then
     `POST /api/send` to move the balance to the second controlled coinos account.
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

State (`state/state.json`) is the dedup ledger: groups/wallets (NX80205), runs/tokens/replays
(NX80263), zap receipt, all keyed by hashes / event ids. The workflow commits it with
`GITHUB_TOKEN` only when it actually changed (no commit churn on idle runs).

## Actions secrets

| Secret | Purpose |
| --- | --- |
| `EMAIL_PASSWORD` | email.justodo.shop web login password (session cookie) |
| `EMAIL_API_KEY` | external API key (`X-API-Key`) for the NXZAP receipt row |
| `COINOS_TOKEN_MAIN` | coinos primary account api_token (receiver) |
| `COINOS_TOKEN_SECOND` | coinos second account api_token (withdrawal destination) |
| `COINOS_SECOND_USERNAME` | coinos second account username |
| `STATE_ENC_KEY` | 32-byte hex key for AES-256-GCM state encryption |

`ADMIN_PUBKEYS` defaults to the production admin pubkeys in `src/config.js`.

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

The GitHub Pages repository (`nelsonjacqueline930.github.io`) is only read (LNURL info GET);
nothing in this repo modifies it.
