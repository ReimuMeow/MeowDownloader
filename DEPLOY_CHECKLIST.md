# REIMU Public — deployment checklist

## Before first deploy
- [ ] Create a public repository without `.env`, cookies, tokens, tickets, JWT URLs, logs, or downloads.
- [ ] Review the complete Git history for secrets, not just the current tree.
- [ ] Deploy the `render.yaml` Blueprint as a Free web service.
- [ ] Verify `/api/health`, homepage, HTTPS, and static assets.
- [ ] Verify the correct visitor IP reaches the rate limiter through the Render proxy; do not trust arbitrary forwarded headers.
- [ ] Add Cloudflare proxy/WAF/rate-limiting rules if using a custom domain.
- [ ] Run real tests for every allowlisted platform and confirm the provider's terms permit the intended usage.

## Mandatory security gate before unrestricted public launch
- [ ] Add network-level egress controls for extractor traffic. The submitted URL allowlist and safe urllib redirect handler do not fully constrain all requests made internally by yt-dlp or third-party extractors to discovered media/CDN URLs.
- [ ] Verify that no extractor can reach loopback, private, link-local, multicast, reserved, or cloud metadata destinations, including through DNS rebinding and redirects.
- [ ] Verify per-visitor rate limiting with the actual reverse-proxy topology; the in-process limiter is not distributed.
- [ ] Test concurrent load and memory usage within the 512 MB Free instance.
- [ ] Verify file size limits, task expiry, and cleanup under interrupted downloads and process restarts.
- [ ] Add a chosen LICENSE before describing the repository as open-source software. Public visibility alone does not grant reuse rights.

## Free-tier behavior
Render Free may sleep, restart, and lose local files. Queue state and download results are ephemeral; this deployment is suitable for a hobby/closed-beta trial, not guaranteed availability.
