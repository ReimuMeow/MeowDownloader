# Security policy — REIMU Public

## Reporting

Do not publish tokens, cookies, private URLs, personal data, or unredacted logs in public issues. If GitHub Private Vulnerability Reporting is enabled for this repository, use it for security reports.

## Deployment gate

This repository is a public-deployment candidate, not a security certification. Before opening the service to unrestricted public traffic, complete all items in `DEPLOY_CHECKLIST.md`, especially outbound network isolation for yt-dlp extractors and correct client-IP handling behind the hosting proxy.

## Secrets

Never commit `.env`, cookies, session files, MusicalDown token/ticket/JWT URLs, download files, or logs. Rotate any secret that has entered Git history; deleting it in a later commit is not sufficient.
