# Lab Write-Up: Linux File Permissions Auditing & SSH Hardening

**Environment:** Ubuntu Linux 24.04 LTS  
**Frameworks & Controls:** Principle of Least Privilege (PoLP), NIST CSF (`PR.AC` – Identity Management & Access Control, `PR.IP` – Protective Technology)  
**Objective:** Audit overly permissive system files, restrict access to sensitive configuration files, and harden the OpenSSH daemon (`sshd`) against unauthorized remote access and brute-force attacks.

---

## Part 1: Auditing & Securing Linux File Permissions

### 1.1 Identifying World-Writable Files & Sensitive Permissions
Misconfigured file permissions allow unprivileged local users to read sensitive credentials or tamper with executable scripts.

```bash
# Check current permissions on critical authentication files
ls -l /etc/passwd /etc/shadow /etc/ssh/sshd_config

# Search /etc for any world-writable files (excluding symbolic links)
find /etc -type f -perm -0002 -ls 2>/dev/null
