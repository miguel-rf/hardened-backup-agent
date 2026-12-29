# Security Policy — Hardened Backup Agent

## Reporting a Vulnerability

Please **do not** open public GitHub issues with exploit details.

* **Primary channel:** [GitHub Private Vulnerability Reporting](https://github.com/miguel-rf/hardened-backup-agent/security/advisories/new) (Security tab → *Report a vulnerability*).
* **Key management notice:** never store `backup_key.key` inside the same S3 bucket as encrypted archives. Store the client-side AES-256-GCM key in an independent secret manager or offline hardware backup.
