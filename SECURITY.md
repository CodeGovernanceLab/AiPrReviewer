# Security Policy

## Supported version

Security fixes are applied to the latest commit on the `main` branch.

## Reporting a vulnerability

Do not open a public issue or pull request for suspected vulnerabilities in
`CodeGovernanceLab/AiPrReviewer`.

Use GitHub Private Vulnerability Reporting for this repository:

1. Open the repository **Security** tab.
2. Select **Advisories**.
3. Choose **Report a vulnerability**.

Include the affected component, reproduction steps, expected impact, and the
commit SHA you tested. Relevant components include the review core, Cloudflare
Workflow adapter, local CLI adapter, deployment guard, webhook verification,
review receipts, and provider routing.

## Sensitive information

- Never include real API keys, GitHub App private keys, webhook secrets,
  service-account JSON, account IDs, private hostnames, or personal data.
- Use clearly synthetic placeholders in reproduction cases.
- If a credential may have been exposed, revoke or rotate it before continuing
  the report.

## Disclosure and remediation

Security fixes must use the normal pull-request path and pass CI, secret
scanning, CodeQL, and PR governance checks before merge. Downstream deployments
and credential rotations are handled separately from the source-code merge.
