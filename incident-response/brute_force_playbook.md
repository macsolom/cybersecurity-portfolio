# Incident Response Playbook: SSH Brute-Force Alert

**NIST CSF Alignment:** Detect (DE.CM) & Respond (RS.AN / RS.MI)

## 1. Triage & Verification
* Confirm alert volume in SIEM or authentication logs (`/var/log/auth.log`).
* Check whether any `Accepted password` events followed the burst of failures from the same source IP.
* Verify if the source IP belongs to an authorized internal scanner or corporate VPN.

## 2. Containment
* Block the offending external IP at the perimeter firewall or host-based firewall (`ufw deny from <IP>`).
* If a valid account was compromised, immediately disable the account or force a password reset and revoke active sessions.

## 3. Eradication & Recovery
* Audit `/etc/passwd` and `~/.ssh/authorized_keys` for unauthorized persistence mechanisms.
* Confirm SSH configuration enforces key-based authentication and disables root login (`PermitRootLogin no`).

## 4. Lessons Learned
* Document timeline, indicators of compromise (IoCs), and firewall rule updates in the incident ticket.
