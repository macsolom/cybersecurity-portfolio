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
```

### 1.2 Enforcing Least Privilege on Sensitive Files & SSH Keys
Ensured `/etc/shadow` restricts read access strictly to `root` and the `shadow` group, and locked down a simulated administrative user's `.ssh` directory so OpenSSH rejects unauthorized access.

```bash
# Restrict /etc/shadow permissions (Owner: rw-, Group: r--, Others: ---)
sudo chmod 640 /etc/shadow
sudo chown root:shadow /etc/shadow

# Secure user SSH directory and authorized keys
chmod 700 ~/.ssh
chmod 600 ~/.ssh/authorized_keys
```

| Target Path | Octal Mode | Symbolic Mode | Security Rationale |
| :--- | :--- | :--- | :--- |
| `/etc/shadow` | `640` | `-rw-r-----` | Prevents non-privileged users from reading password hashes. |
| `/etc/ssh/sshd_config` | `600` | `-rw-------` | Prevents standard users from viewing or altering SSH daemon rules. |
| `~/.ssh` | `700` | `drwx------` | Restricts directory traversal strictly to the account owner. |
| `~/.ssh/authorized_keys` | `600` | `-rw-------` | Prevents other users from injecting unauthorized public keys. |

---

## Part 2: Hardening the OpenSSH Daemon (`sshd`)

### 2.1 Configuration Backup & Hardening Edits
Before modifying `/etc/ssh/sshd_config`, created a timestamped backup and updated key parameters to eliminate common attack vectors:

```bash
# Backup original configuration
sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak

# Harden SSH daemon settings
sudo nano /etc/ssh/sshd_config
```

**Applied Configuration Directives:**

```text
# Disable direct root login over SSH
PermitRootLogin no

# Enforce SSH key-based authentication and block password brute-forcing
PasswordAuthentication no
PubkeyAuthentication yes

# Limit authentication attempts per connection and restrict idle sessions
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2

# Disable legacy/unused forwarding features
X11Forwarding no
PermitEmptyPasswords no
```

### 2.2 Syntax Validation & Service Reload
Validated the configuration file before restarting the service to prevent administrative lockout:

```bash
# Test sshd configuration syntax (returns no output if valid)
sudo sshd -t

# Reload the SSH service to apply changes
sudo systemctl reload ssh
```

---

## Part 3: Verification & Host Firewall Enforcement

Confirmed active daemon settings and restricted inbound SSH traffic using Uncomplicated Firewall (`ufw`):

```bash
# Verify effective runtime SSH settings
sudo sshd -T | grep -E "permitrootlogin|passwordauthentication|maxauthtries"

# Enable rate-limiting on SSH connections via UFW to mitigate brute-force bursts
sudo ufw limit 22/tcp
sudo ufw enable
sudo ufw status verbose
```

### Expected Verification Output
```text
permitrootlogin no
passwordauthentication no
maxauthtries 3
```

---

## Key Takeaways & SOC Relevance
* **Defense in Depth:** Combining key-only authentication (`PasswordAuthentication no`), disabled root login (`PermitRootLogin no`), and `ufw limit` rules neutralizes automated credential-stuffing bots before alerts overwhelm SIEM queues.
* **Change Control Discipline:** Always backing up `sshd_config` and running `sshd -t` prior to reloading prevents accidental remote lockouts on production Linux servers.
