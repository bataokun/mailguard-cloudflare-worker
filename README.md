# mailguard-cloudflare-worker

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/bataokun/mailguard-cloudflare-worker)

[日本語](README.ja.md)

A Cloudflare Worker that sorts mail arriving at a Cloudflare Email
Routing catch-all address. It assumes you assign a separate address
to each service.

1. Reserved local parts such as `admin@` and `root@` are rejected
   with an SMTP 5xx error.
2. Mail with dangerous attachments (including archives such as
   zip), unparseable mail, and mail with
   a Cloudflare spam score of 4 or higher is treated as spam without
   asking the AI. Mail larger than the parse limit and up to the
   accept limit is treated as spam too, and mail above the accept
   limit (5 MiB by default, including legitimate mail) is rejected. (The dangerous-attachment and oversize actions
   are configurable.)
3. All remaining mail is judged by a Workers AI decision model
   (Clef by default).
4. Non-spam goes to your normal destination; spam goes to a
   dedicated spam address (or to the normal destination while in
   shadow mode).

## Setup

You need a Cloudflare account with a domain on Cloudflare and a
GitHub account (the Deploy button copies this repository to your
GitHub account). The Workers Free plan is sufficient.

1. **Enable Email Routing.** In the Cloudflare dashboard, go to
   **Compute** > **Email Service** > **Email Routing**
   ([direct link](https://dash.cloudflare.com/?to=/:account/email-service/routing)).
   Add your destination address under **Destination addresses** and
   approve it from the verification email. If you plan to use a
   dedicated spam address, add and approve that one too.
2. **Deploy.** Click the button above. The repository is copied to
   your GitHub account, and you are asked for
   `DESTINATION_ADDRESS` (your normal destination). The spam address
   is not requested, so the Worker starts in shadow mode; add
   `SPAM_DESTINATION_ADDRESS` later in the dashboard (see
   [Variables](#variables)).
3. **Point the catch-all at the Worker.** Go to **Compute** >
   **Email Service** > **Email Routing** > **Routing Rules**.
   Enable the **Catch-all rule**, set the action to
   **Send to a Worker**, and pick the deployed Worker (named
   `mailguard-cloudflare-worker` by default) as the destination.

The Worker starts in shadow mode until `SPAM_DESTINATION_ADDRESS` is
set. Run it that way for a few days: compare the AI probabilities in
the verdict headers (`X-Mailguard-AI-Spam` and
`X-Mailguard-AI-Phishing`) against the actual mail, and tune
`SPAM_AI_THRESHOLD` and `PHISHING_AI_THRESHOLD` if needed. Once you
are satisfied, add `SPAM_DESTINATION_ADDRESS` under **Settings** >
**Variables and Secrets** in the Worker's dashboard to start
diverting spam. Mail treated as spam by a deterministic rule
(dangerous attachment, oversize, parse failure, Cloudflare score)
has no AI probabilities, because the AI was not asked.

### Deploying from the command line

The button is not required. With Node.js and a Cloudflare login
(`npx wrangler login`), run from the repository root:

```sh
npm install
npm test
npx wrangler deploy
```

Then set the variables under **Settings** > **Variables and Secrets**
in the Worker's dashboard as described above.

## Variables

Only `DESTINATION_ADDRESS` is required. The rest are optional and
fall back to the defaults below, as does an invalid threshold,
size, or action value. `DESTINATION_ADDRESS` is requested
during deployment via the button; all variables can be added or
changed later under **Settings** > **Variables and Secrets** in the
Worker's dashboard, and values set there survive redeploys.

| Variable | Description |
| --- | --- |
| `DESTINATION_ADDRESS` (required) | Normal destination (a verified Email Routing destination address) |
| `SPAM_DESTINATION_ADDRESS` | Spam destination (a verified address). Unset means shadow mode: spam is delivered to the normal destination |
| `SPAM_AI_THRESHOLD` | AI spam probability threshold, above 0 and at most 1. Default `0.8` |
| `PHISHING_AI_THRESHOLD` | AI phishing probability threshold, above 0 and at most 1. Default `0.65` |
| `MAX_PARSE_BYTES` | Size limit for full parsing and judging. Default `1000000`; capped at `MAX_MESSAGE_BYTES` |
| `MAX_MESSAGE_BYTES` | Size limit for accepting mail. Default `5242880` (5 MiB). Larger mail is rejected with 5xx; values above Cloudflare's 25 MiB inbound limit are capped at 25 MiB |
| `OVERSIZE_ACTION` | Handling of mail above `MAX_PARSE_BYTES` and at or below `MAX_MESSAGE_BYTES`. `spam` (default): treat as spam without parsing; `reject`: reject with 5xx; `allow`: skip MIME parsing and judge from headers only (body and attachments are not inspected) |
| `DANGEROUS_ATTACHMENT_ACTION` | Handling of mail with dangerous attachments. `spam` (default): treat as spam without asking the AI; `reject`: reject with 5xx; `allow`: disable the check |
| `AI_MODEL` | Decision model ID. Default `@cf/cloudflare/clef` |

## How judging works

The AI receives the recipient alias (the part before `@`), sender,
Reply-To, subject, a body excerpt, link domains, and attachment
filenames and MIME types, along with the authentication results
(SPF / DKIM / DMARC) and Cloudflare's spam score, and returns
probabilities for "spam" and "phishing". The spam criteria state
explicitly that legitimate mail the recipient expects (order and
shipping notices, receipts, account and security alerts,
verification codes, and the like) is not spam, and that urgency
alone does not make mail spam.

Mail is treated as spam when any of the following holds:

- AI spam probability at or above the threshold
- AI phishing probability at or above the threshold
- Cloudflare spam score of 4 or higher (settled without asking the
  AI)
- DMARC failure and AI probability (the higher of spam and
  phishing) of 0.5 or higher
- Size above `MAX_PARSE_BYTES` and at or below `MAX_MESSAGE_BYTES`
  with the default `OVERSIZE_ACTION=spam`
- A dangerous attachment extension (executables, scripts, archives,
  legacy or macro-enabled Office files, html/svg, and similar) with
  the default `DANGEROUS_ATTACHMENT_ACTION=spam`
- MIME parsing failed (mail whose contents cannot be inspected is
  not let through)

Attachments are checked by filename extension. Related inline images
(HTML logos and the like) are exempt when the part has a recognized
image MIME type, an inline (or absent) disposition, and a safe image
extension. Archive contents are never opened.

Size handling switches by band. Only mail at or below
`MAX_PARSE_BYTES` is read in full (body and attachments); mail above
`MAX_MESSAGE_BYTES` is rejected. This helps keep the Worker within
the Workers Free plan CPU limit (10 ms per invocation), and the
parser has its own limits as well. Workers Logs is enabled, so you
can watch CPU usage and tune `MAX_PARSE_BYTES` from real data. Logs
contain verdict summaries only, never sender, recipient, subject,
body, or attachment names.

If the AI errors, is unavailable, runs out of free quota, or times
out (8 seconds), mail is forwarded to the normal destination
unchecked rather than lost. AI calls consume your Workers AI quota
([pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/)).
If forwarding to the spam address
fails, the mail is re-sent to the normal destination.

Forwarded mail carries these headers (each AI probability header is
present only when the AI returned that probability, so they are
absent when it was skipped or failed):

- `X-Mailguard-Verdict` — `ham` / `spam` / `unchecked`
- `X-Mailguard-AI` — `ok` / `error` / `unavailable` / `skipped`
- `X-Mailguard-AI-Spam` / `X-Mailguard-AI-Phishing` — AI probabilities
- `X-Mailguard-Cf-Score` — Cloudflare spam score (when available)
- `X-Mailguard-Reasons` — why the mail was treated as spam (spam only)
- `X-Mailguard-Shadow` — `1` when a spam verdict is delivered to the
  normal destination because no spam address is set
- `X-Original-Recipient` — the original recipient address

## Notes

- Enabled named rules take precedence over the catch-all. If a
  forwarding rule for `admin@` or similar is left in place, that
  address never reaches this Worker.
- Because addresses such as `admin@`, `postmaster@`, and `webmaster@`
  are rejected, email-based certificate and domain ownership
  validation sent to them will not work. Use DNS record validation
  instead.
- The reserved-name list is `RESERVED` in `src/index.js`. Variants
  are rejected too: with numbers or separators (`support-1@`,
  `info2026@`), with separators inside the name (`sys-admin@`,
  `a.d.m.i.n@`), and with a `+tag` suffix (`admin+tag@`).
- Workers AI models are sometimes deprecated. If verdicts turn
  into nothing but `unchecked`, switch `AI_MODEL` to a current
  model.

## Verifying

Send mail from an external account and check:

- `admin@your-domain` → bounces, reaches neither destination
- Normal mail to a per-service address → arrives at the normal
  destination with verdict `ham` (or `unchecked` if the AI is down)
- Mail with a dangerous attachment (for example `.exe` or `.zip`)
  → verdict `spam` with reason `dangerous-attachment`, unless its
  action is changed
- Mail above `MAX_MESSAGE_BYTES` → bounces (5xx)

## License

MIT (see `LICENSE`).
