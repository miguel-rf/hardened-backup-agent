# Hardened Backup Agent

[![CI](https://github.com/miguel-rf/hardened-backup-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/miguel-rf/hardened-backup-agent/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue)](pyproject.toml)
[![Encryption](https://img.shields.io/badge/Cipher-AES--256--GCM-green)](src/backup_agent/crypto.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey)](LICENSE)

A security-hardened Python backup and disaster-recovery CLI that compresses, encrypts client-side with **AES-256-GCM**, verifies integrity via **SHA-256 + AAD**, and ships archives to an offsite AWS S3 vault — designed as the companion agent to [**`miguel-rf/secure-cloud-vault`**](https://github.com/miguel-rf/secure-cloud-vault).

---

## Architecture

```mermaid
flowchart LR
    SRC["Local Directory\n(skips symlinks & devices)"] -->|tar.gz in TemporaryDirectory| ENC["AES-256-GCM (HBA2)\nRandom 96-bit nonce + AAD\n0600 offline key"]
    ENC -->|HTTPS + SSE-KMS/AES256\n+ x-amz-meta-sha256| S3["AWS S3 Vault\n(secure-cloud-vault)\nObject Lock + Versioning + KMS"]
    S3 -->|Download to TemporaryDirectory\nVerify SHA-256 + GCM Tag + AAD| DEC["Safe Extract\nAnti-Tar-Slip CWE-22\nPython filter=data"]
    DEC --> DST["Restored Directory\n(zero temp artifacts left on disk)"]
```

---

## Security Controls Implemented

| Risk / Failure Mode | Defense in `hardened-backup-agent` |
| :--- | :--- |
| **Compromised cloud storage / plaintext leaks** | Client-side **AES-256-GCM** (`HBA2` envelope) with a fresh 96-bit random nonce per archive; cloud provider only ever sees ciphertext. |
| **Silent object swapping or bit-flip tampering** | Object filename bound as **GCM AAD** + independent **SHA-256** digest verified against S3 object metadata before decryption. |
| **Accidental key overwrite (self-lockout)** | Dedicated `backup-agent keygen` creates keys atomically with `O_EXCL` and `0600` permissions, refusing to overwrite existing keys. `load_key_file` rejects overly permissive POSIX modes. |
| **Tar Slip / Path Traversal (`CVE-2007-4559` / `CWE-22`)** | Downloads always go to an isolated `TemporaryDirectory` (never trusting S3 keys as local filenames); every tar member is validated against `..`, absolute paths, symlinks, hardlinks, and device files before `filter="data"` extraction. |
| **Residual plaintext/ciphertext on host disk** | All intermediate `.tar.gz` and `.tar.gz.enc` files live exclusively inside ephemeral `TemporaryDirectory` scopes and are cleaned automatically on exit. |
| **S3 pagination truncation (>1,000 objects)** | Uses `list_objects_v2` paginators filtered strictly to `.tar.gz.enc` archives under the configured prefix. |
| **Continuous static security checks** | SHA-pinned GitHub Actions CI enforcing `ruff`, `mypy --strict`, **Bandit SAST**, and `pytest` unit/security tests on every push and PR. |

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/miguel-rf/hardened-backup-agent.git
cd hardened-backup-agent
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Generate a Client-Side Key (Once)

```bash
backup-agent keygen --key-file ./backup_key.key
```

> Store a secure offline copy of `backup_key.key` outside the S3 vault. Re-running `keygen` refuses to overwrite an existing key.

### 3. Configure Environment

Copy `.env.example` to `.env` (or rely on IAM Roles / AWS SSO — preferred over static keys):

```bash
cp .env.example .env
```

### 4. Run Backup, List, and Restore

```bash
# Encrypt and upload to S3 (with optional AWS KMS CMK from secure-cloud-vault)
backup-agent backup --source ./data_to_backup --bucket my-secure-vault --key-file ./backup_key.key

# List encrypted backups in the vault
backup-agent list --bucket my-secure-vault

# Download latest backup, verify SHA-256 + AES-256-GCM + Tar-Slip checks, and restore
backup-agent restore --bucket my-secure-vault --dest ./restored_data --key-file ./backup_key.key
```

*(Backward-compatible wrappers `python src/backup.py` and `python src/restore.py` remain available.)*

---

## Companion Infrastructure

Provision the hardened, immutable AWS S3 + KMS + least-privilege IAM target vault with [**`miguel-rf/secure-cloud-vault`**](https://github.com/miguel-rf/secure-cloud-vault).
