# Case Study: Investigating Suspicious Outbound HTTP Beaconing & Cleartext Credential Exposure in Wireshark

**Tooling:** Wireshark, `tshark`  
**Protocols Analyzed:** DNS, TCP, HTTP  
**Frameworks & Controls:** NIST CSF (`DE.AE` – Anomalies & Events, `RS.AN` – Analysis), MITRE ATT&CK (`T1071.001` – Application Layer Protocol: Web Protocols, `T1552.001` – Unsecured Credentials)  
**Objective:** Triage an Intrusion Detection System (IDS) alert for anomalous outbound web traffic from an internal workstation, isolate the malicious session using Wireshark display filters, extract Indicators of Compromise (IoCs), and define containment steps.

---

## 1. Alert Context & Triage Summary

* **Alert Trigger:** Perimeter IDS flagged repeated outbound HTTP `POST` requests at regular 60-second intervals from internal workstation `10.10.24.105` to an uncategorized external IP (`198.51.100.77`).
* **Capture Scope:** 15-minute packet capture (`suspicious_outbound_traffic.pcap`, 14,820 packets) collected at the network tap.
* **Initial Verdict:** **True Positive** — Confirmed periodic Command-and-Control (C2) style HTTP beaconing paired with cleartext credential transmission over an unencrypted internal portal login prior to the beacon onset.

---

## 2. Step-by-Step Packet Analysis Workflow

### 2.1 High-Level Protocol & Conversation Overview
Before filtering individual packets, reviewed **Statistics → Protocol Hierarchy** and **Statistics → Conversations (IPv4 tab)** to establish baseline traffic distribution and identify top talkers:

* **Protocol Distribution:** 88% TLSv1.3 (normal encrypted browsing), 7% DNS, 4% HTTP (unencrypted), 1% ARP/ICMP.
* **Top External Conversation:** `10.10.24.105` ↔ `198.51.100.77` accounted for 100% of the unencrypted HTTP `POST` traffic.

### 2.2 Isolating Suspicious Traffic with Display Filters
Applied targeted Wireshark display filters to strip out routine encrypted traffic and isolate the suspicious host's DNS lookups and HTTP requests:

```text
# Isolate all traffic involving the flagged internal host and external IP
ip.addr == 10.10.24.105 && ip.addr == 198.51.100.77

# Filter specifically for HTTP requests to inspect URI paths and methods
ip.src == 10.10.24.105 && http.request

# Correlate DNS queries made immediately prior to the external HTTP connection
ip.src == 10.10.24.105 && dns.qry.name contains "update-sync"
```

### 2.3 Inspecting HTTP Streams & Payload Details
Right-clicked the first anomalous HTTP packet and selected **Follow → HTTP Stream** to reconstruct the full client-server exchange:

```http
POST /api/v1/checkin HTTP/1.1
Host: cdn-update-sync[.]net
User-Agent: Mozilla/5.0 (compatible; WinHttpRequest/5.1)
Content-Type: application/x-www-form-urlencoded
Content-Length: 64

host=WKSTN-FIN-04&user=j.miller&os=Win11&status=ready
```

**Key Analytical Findings:**
1. **Regular Beaconing Interval:** Packet timestamps (`Time Display Format → Seconds Since Previous Displayed Packet`) showed exact `60.02s` intervals between `POST /api/v1/checkin` requests—characteristic of automated C2 check-in scripts rather than human browsing.
2. **Anomalous User-Agent:** The request used `WinHttpRequest/5.1` rather than a standard corporate browser string (`Chrome`/`Edge`), indicating a background script or binary making direct API calls.
3. **Cleartext Credential Exposure:** Filtering earlier in the capture with `http.request.method == "POST"` also uncovered an unrelated internal web form submitting a username and password in plaintext over HTTP (Port 80) rather than HTTPS (Port 443).

---

## 3. Extracted Indicators of Compromise (IoCs)

| Indicator Type | Value | Context / Role in Incident |
| :--- | :--- | :--- |
| **Internal Host IP** | `10.10.24.105` (`WKSTN-FIN-04`) | Compromised source workstation initiating outbound beacons. |
| **External C2 IP** | `198.51.100.77` | Destination server receiving periodic check-in payloads. |
| **Malicious Domain** | `cdn-update-sync[.]net` | Resolved via DNS query 1.2 seconds before first HTTP `POST`. |
| **URI Path** | `/api/v1/checkin` | Endpoint used to exfiltrate host metadata (`host`, `user`, `os`). |
| **User-Agent String** | `Mozilla/5.0 (compatible; WinHttpRequest/5.1)` | Non-browser HTTP client signature useful for SIEM/proxy hunting. |

---

## 4. Containment & Remediation Recommendations

1. **Network Containment:** Block outbound traffic to `198.51.100.77` and sinkhole `cdn-update-sync[.]net` at the perimeter firewall and DNS resolver.
2. **Host Isolation & Forensics:** Isolate workstation `10.10.24.105` via EDR, inspect active scheduled tasks and running processes making outbound HTTP calls, and reimage if persistence is confirmed.
3. **Credential Hygiene:** Force a password reset for user `j.miller` and enforce HTTPS/TLS encryption on the internal web portal where cleartext credentials were observed.
4. **Detection Engineering:** Create a SIEM correlation rule alerting on non-browser User-Agent strings (`WinHttpRequest`) making periodic outbound HTTP `POST` requests to newly registered domains.
