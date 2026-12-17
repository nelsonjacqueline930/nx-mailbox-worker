# rebump-articles

Durable periodic re-bump for the four nostria.app `kind:30023` payload articles
(`d = nostr-bitcoin-social-layer-1797297384`, `nostr-relays-beginners-guide-1797297384`,
`lightning-zaps-explained-1797297384`, `xss-app-1797506887`).

nostria.app `/articles -> Public` subscribes `{kinds:[30023], limit:20}`. The target relays
reject `created_at` more than ~900s in the future (`created_at too late` / ditto
`created_at_upper_limit=900`), while `created_at = now + 880s` is accepted. Each scheduled
run re-signs the same byte-identical canonical content with a fresh `created_at`
(`now + 880 + i`, `published_at` synced) so the four articles stay at the top of the
limit:20 feed.

`rebump_articles.js` asserts before signing:

- `NOSTR_SK_MAIN/EXTRA1/EXTRA2` derive the canonical author pubkeys
  `19659e0e…` / `45581908…` / `e9fd31e6…`;
- content is byte-identical to `articles_canonical.json` and a `urlsToMarkdownLinks`
  fixed point;
- `NX80205` / `NX80263` markers and the `d` tag are unchanged. Kind 0 is never touched.

It publishes to ribo.nostria.app, ribo.eu.nostria.app, ribo.us.nostria.app, nos.lol,
relay.primal.net, relay.ditto.pub, relay.damus.io (a damus 503/rate-limit is non-fatal).

## Workflow

`.github/workflows/rebump-articles.yml`

- `schedule: cron '*/10 * * * *'` (default mode: skip if the latest event is still
  >= now+600s ahead, otherwise re-bump)
- `workflow_dispatch` input `mode`: `bump` (default) | `force` | `check` | `dry-run`

## Secrets

`NOSTR_SK_MAIN`, `NOSTR_SK_EXTRA1`, `NOSTR_SK_EXTRA2` — 64-hex secret keys of the three
article authors. The `app` variant (`d = xss-app-1797506887`) reuses `NOSTR_SK_MAIN`.
