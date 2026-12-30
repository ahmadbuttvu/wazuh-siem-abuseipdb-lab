# Wazuh Active Response with AbuseIPDB

Automated containment of high-risk SSH source IPs in **Wazuh Manager** by combining **AbuseIPDB API v2** threat intelligence enrichment with Wazuh's built-in `firewall-drop` Active Response (`local`, timeout: `180s`).

- **Author:** Ahmad Butt (`ahmadbuttvu`)
- **Date:** December 22, 2026
- **Platform:** Wazuh Manager (`wazuh-server`)
- **Threat Intel:** AbuseIPDB API v2 (`https://api.abuseipdb.com/api/v2/check`) + InsecureWeb Threat Intel (`110001`)
- **Active Response:** `firewall-drop` (`local`, `timeout: 180` seconds)
- **Custom Rules:** `100004` (level 10), `100005` (level 14), `100006` (level 12 — trigger)
- **Built-in AR Rules:** `651` (Host Blocked), `652` (Host Unblocked)

---

## How It Works

1. **Log Detection:** Monitors SSH authentication logs, including `/var/log/test.log` configured as `syslog` in `ossec.conf`.
2. **Threat Intel Enrichment:** On suspicious public IP alerts (e.g., rule `110001`), `custom-abuseipdb` queries AbuseIPDB API v2 for reputation data.
3. **High-Risk Rule Match (`100006`):** Chains off rule `100004` and matches `abuse_confidence_score` `80`–`100` via PCRE2.
4. **Active Response Block (`651`):** Triggers `firewall-drop` locally on `wazuh-server` (`command: add`).
5. **Automatic Unblock (`652`):** Removes the firewall rule after `180` seconds (`command: delete`).

---

## Configuration

### 1. Global Whitelist (`/var/ossec/etc/ossec.conf`)
Add trusted/admin/manager IPs before enabling active response so you do not lock yourself out:

```xml
<!-- Active response -->
<global>
  <white_list>127.0.0.1</white_list>
  <white_list>^localhost.localdomain$</white_list>
  <white_list>172.31.0.2</white_list>
  <white_list>fd17:625c:f037:2::3</white_list>
  <white_list><YOUR_PUBLIC_IP></white_list>
</global>
