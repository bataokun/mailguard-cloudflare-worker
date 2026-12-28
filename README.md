# mailguard-cloudflare-worker

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/bataokun/mailguard-cloudflare-worker)

[日本語](README.ja.md)

A Cloudflare Worker that sorts mail arriving at a Cloudflare Email
Routing catch-all address. It assumes you assign a separate address
to each service.

1. Reserved local parts such as `admin@` and `root@` are rejected
   with an SMTP 5xx error.
2. Mail with dangerous attachments, oversize mail, and mail that
   cannot be parsed are treated as spam without asking the AI.
3. Everything else is judged by a Workers AI decision model
   (Clef by default).
4. Non-spam goes to your normal destination; spam goes to a
   dedicated spam address (or to the normal destination while in
   shadow mode).

## Setup

You need a domain on Cloudflare.

1. **Enable Email Routing.** Dashboard → your domain → **Email** →
   **Email Routing**. Add your destination address under
   **Destination addresses** and approve it from the verification
   email. If you use a dedicated spam address, add and approve
   that one too.
2. **Deploy.** Click the button above. The repository is copied to
   your GitHub account, and you are asked for
   `DESTINATION_ADDRESS` (required, your normal destination) and
   `SPAM_DESTINATION_ADDRESS` (optional, the spam destination).
   Leaving `SPAM_DESTINATION_ADDRESS` empty enables shadow mode:
   mail judged spam still goes to the normal destination.
3. **Point the catch-all at the Worker.** **Email Routing** →
   **Routing rules** → enable the **Catch-all rule**, set the
   action to **Send to a Worker**, and pick
   `mailguard-cloudflare-worker` as the destination.

Start in shadow mode for a few days: leave the spam address unset,
compare the probabilities in the verdict headers against the actual
mail, tune the thresholds, and only then set the spam address.

## Variables

Only `DESTINATION_ADDRESS` is required. The rest are optional and
fall back to the defaults below. Variables are set in the dashboard
and survive redeploys.

| Variable | Description |
| --- | --- |
| `DESTINATION_ADDRESS` (required) | Normal destination (verified address) |
| `SPAM_DESTINATION_ADDRESS` | Spam destination (verified address). Unset means shadow mode |
| `SPAM_AI_THRESHOLD` | AI spam probability threshold. Default `0.8` |
| `PHISHING_AI_THRESHOLD` | AI phishing probability threshold. Default `0.65` |
| `MAX_PARSE_BYTES` | Size limit for full parsing and judging. Default `1000000` |
| `MAX_MESSAGE_BYTES` | Size limit for accepting mail. Default `5242880` (5 MiB). Larger mail is rejected with 5xx |
| `OVERSIZE_ACTION` | Handling of mail between the parse limit and the accept limit. `spam` (default) / `reject` / `allow` |
| `DANGEROUS_ATTACHMENT_ACTION` | Handling of mail with dangerous attachments. `spam` (default) / `reject` / `allow` |
| `AI_MODEL` | Decision model ID. Default `@cf/cloudflare/clef` |

## How judging works

The AI receives the subject, sender, a body excerpt, link domains,
and attachment filenames, along with the authentication results
(SPF / DKIM / DMARC) and Cloudflare's spam score, and returns
probabilities for "spam" and "phishing". The judging criteria state
explicitly that order confirmations, verification codes, and
security notices you expect are legitimate even when worded
urgently.

Mail is treated as spam when any of the following holds:

- AI spam probability at or above the threshold
- AI phishing probability at or above the threshold
- Cloudflare spam score of 4 or higher
- DMARC failure and AI probability (the higher of spam and
  phishing) of 0.5 or higher
- Size between the parse limit and the accept limit
  (configurable via `OVERSIZE_ACTION`)
- A dangerous attachment extension (executables, scripts,
  archives, macro-enabled Office files, html/svg, and similar;
  configurable via `DANGEROUS_ATTACHMENT_ACTION`)
- MIME parsing failed (mail whose contents cannot be inspected
  is not let through)

Size handling switches by band. Only mail at or below the parse
limit is read in full (body and attachments); mail above the accept
limit is rejected. This keeps the Worker inside the Workers Free
plan CPU limit (10 ms per invocation), and the parser is capped as
well. Workers Logs is enabled, so you can watch CPU usage and tune
`MAX_PARSE_BYTES` from real data. Logs contain verdict summaries
only, never sender, subject, or body.

If the AI errors, runs out of free quota, or times out, mail is
forwarded to the normal destination unchecked rather than lost.
The free quota is 10,000 Neurons per day, which covers a few
hundred Clef judgements a day. If forwarding to the spam address
fails, the mail is re-sent to the normal destination.

Forwarded mail carries verdict headers:

- `X-Mailguard-Verdict` — `ham` / `spam` / `unchecked`
- `X-Mailguard-AI-Spam` / `X-Mailguard-AI-Phishing` — AI probabilities
- `X-Mailguard-Cf-Score` — Cloudflare spam score
- `X-Mailguard-Reasons` — why the mail was treated as spam
- `X-Original-Recipient` — the original recipient address

## Notes

- Enabled named rules take precedence over the catch-all. If a
  forwarding rule for `admin@` or similar is left in place, that
  address never reaches this Worker.
- Because `admin@` / `postmaster@` / `webmaster@` style addresses
  are rejected, email-based certificate and domain ownership
  validation cannot be used. Use DNS record validation instead.
- The reserved-name list is `RESERVED` in `src/index.js`. Variants
  with numbers or separators (`support-1@`, `info2026@`, ...) are
  rejected too.
- Workers AI models are sometimes deprecated. If verdicts turn
  into nothing but `unchecked`, switch `AI_MODEL` to a current
  model.

## Verifying

Send mail from an external account and check:

- `admin@your-domain` → bounces, reaches neither destination
- Normal mail to a per-service address → arrives at the normal
  destination with verdict `ham`
- Obvious sales or scam mail to the same address → verdict
  `spam`. It arrives at the spam address if one is set, or at the
  normal destination in shadow mode

## License

MIT (see `LICENSE`).
