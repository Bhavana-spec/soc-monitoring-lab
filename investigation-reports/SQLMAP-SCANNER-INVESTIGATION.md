# SOC Investigation Report 08 — SQLMap Scanner User-Agent Detected

## 1. Incident Overview

| Field | Details |
|---|---|
| Alert Name | SQLMap scanner user agent detected |
| Signature ID | 1000108 |
| Detection Source | Suricata IDS |
| Severity | Low (Priority 3) |
| Timestamp | 25 November 2026, 16:40:50 UTC |
| Event Type | Network Security Alert |
| Investigation Status | Detection Validated |
| Environment | Enterprise SOC Monitoring & Detection Lab |

## 2. Alert Details

The following information was extracted from the Suricata EVE JSON event.

| Field | Details |
|---|---|
| Source IP | `172.21.0.1` |
| Source Port | `64564` |
| Destination IP | `172.21.0.2` |
| Destination Port | `80` |
| Network Protocol | TCP |
| Application Protocol | HTTP |
| IP Version | IPv4 |
| Suricata Action | Allowed |
| Detection Rule ID | `1000108` |
| Rule Revision | `1` |
| Alert Severity | `3` |
| Flow ID | `686733212005887` |
| HTTP Method | GET |
| HTTP Status Code | `302` |
| Redirect | `login.php` |

**Initial observation:**

An HTTP GET request originating from `172.21.0.1` triggered the custom Suricata signature for SQLMap scanner identification.

The destination IP `172.21.0.2` corresponds to the DVWA container IP observed during Docker inspection.

The HTTP request contained the User-Agent value `sqlmap/1.8`, which identifies the SQLMap tool.

Suricata recorded the traffic as allowed. The application returned an HTTP redirect to `login.php`.

## 3. Detection Analysis

**Detection Signature:**

`SOC LAB - SQLMap scanner user agent detected`

**Signature ID:** `1000108`

**Detection Category:** Web Application Reconnaissance / SQL Injection Tool Identification

**Configured Rule:**

```suricata
alert http any any -> any 80 (msg:"SOC LAB - SQLMap scanner user agent detected"; flow:established,to_server; http.user_agent; content:"sqlmap"; nocase; sid:1000108; rev:1;)
```

**Rule explanation:**

- `alert http`: Generates an alert for matching HTTP traffic.
- `any any`: Matches any source IP and source port.
- `-> any 80`: Matches traffic directed to destination port 80.
- `flow:established,to_server`: Inspects established traffic travelling towards the server.
- `http.user_agent`: Inspects the HTTP User-Agent header.
- `content:"sqlmap"`: Searches for the string `sqlmap`.
- `nocase`: Makes content matching case-insensitive.
- `sid:1000108`: Identifies the custom detection signature.
- `rev:1`: Indicates the rule revision.

**Detection reasoning:**

SQLMap is an automated tool commonly used to test web applications for SQL injection vulnerabilities.

The HTTP request contained the User-Agent value:

`sqlmap/1.8`

The custom Suricata rule inspected the HTTP User-Agent header, identified the string `sqlmap`, and generated an alert.

This detection can help identify reconnaissance or automated vulnerability-testing activity.

However, a User-Agent match alone does not establish that SQLMap performed SQL injection testing or successfully exploited a vulnerability.

## 4. HTTP Traffic Analysis

The following HTTP metadata was recorded by Suricata.

| Field | Observed Value |
|---|---|
| HTTP Method | GET |
| HTTP Hostname | `localhost` |
| HTTP Port | `8080` |
| User-Agent | `sqlmap/1.8` |
| HTTP Protocol | HTTP/1.1 |
| HTTP Status Code | `302` |
| Redirect | `login.php` |
| Response Length | `0` bytes |

**Observed HTTP Request:**

```http
GET /
User-Agent: sqlmap/1.8
```

**Request analysis:**

The request targeted the root path `/` of the DVWA application.

The User-Agent header explicitly identified SQLMap version 1.8.

This is a useful reconnaissance indicator because automated security tools may identify themselves through their HTTP User-Agent headers.

However, User-Agent values can be modified or spoofed. They should not be treated as definitive proof of the software generating a request.

**Server response analysis:**

The application returned HTTP status `302` and redirected the request to `login.php`.

The response length was recorded as zero bytes.

The recorded response does not demonstrate whether any SQL injection testing was performed successfully.

## 5. Investigation Findings

Based on the available Suricata EVE JSON evidence, the following observations were established:

1. Suricata generated an alert for signature `1000108`.
2. The source IP was `172.21.0.1`.
3. The destination IP was `172.21.0.2`.
4. The destination port was `80`.
5. The HTTP request used the GET method.
6. The requested URI was `/`.
7. The HTTP User-Agent was `sqlmap/1.8`.
8. Suricata recorded the action as `allowed`.
9. The application returned HTTP status `302`.
10. The response redirected the request to `login.php`.
11. The event recorded rule revision `1` and severity `3`.

**Detection observation:**

The custom signature successfully identified the `sqlmap` string in the HTTP User-Agent header.

This validates that the detection rule can identify HTTP requests containing the configured scanner indicator.

The available event does not establish whether the scanner performed vulnerability testing, submitted SQL injection payloads, or obtained unauthorised database access.

**Evidence source:**

`logs/suricata/eve.json`

**Validation command:**

```bash
grep '"signature_id":1000108' logs/suricata/eve.json | tail -1
```

## 6. Impact Assessment

**Potential Security Risk:** Automated SQL injection scanner indicator detected; exploitation not confirmed.

Automated SQL injection tools can be used to identify and test potential SQL injection vulnerabilities.

If used maliciously against a vulnerable application, such activity could potentially result in:

- Unauthorised database access.
- Exposure of sensitive records.
- Unauthorised database modification.
- Authentication bypass.
- Further application compromise.

However, the available evidence does not confirm:

- Successful SQL injection testing.
- Discovery of a database vulnerability.
- Successful database access.
- Extraction of database records.
- Authentication bypass.
- Compromise of the DVWA application.

The detection is based on the HTTP User-Agent value and should be correlated with other network and application evidence.

## 7. Recommended Analyst Actions

If this alert occurred in a production environment, the following actions would be appropriate:

1. **Validate the source:** Identify the system or user associated with source IP `172.21.0.1`.
2. **Review related HTTP activity:** Search for additional requests from the same source.
3. **Inspect request parameters:** Look for SQL injection indicators in query strings, form submissions and HTTP request bodies.
4. **Correlate Suricata alerts:** Check whether SQL injection signatures such as SID `1000101` or SID `1000102` were also triggered.
5. **Review application logs:** Examine application and database logs for suspicious queries or unusual access patterns.
6. **Validate scanner activity:** Determine whether the request originated from an authorised security assessment or an unauthorised source.
7. **Escalate if necessary:** Refer confirmed unauthorised testing or exploitation to the security incident response team.

These are recommended investigation actions and have not been recorded as completed actions in this lab.

## 8. Final Analyst Conclusion

Suricata successfully detected a SQLMap scanner User-Agent using custom signature `1000108`.

The request originated from `172.21.0.1` and targeted the DVWA application at `172.21.0.2` on port `80`.

The HTTP GET request targeted the root path `/` and contained the User-Agent:

`sqlmap/1.8`

The event was recorded with Low priority (3), rule revision `1`, and action `allowed`.

The application returned HTTP status `302` and redirected the request to `login.php`.

The available evidence confirms that the configured SQLMap User-Agent indicator was detected. However, it does not establish whether SQL injection testing or successful exploitation occurred.

**Final Assessment:** SQLMap scanner User-Agent detected. SQL injection exploitation not confirmed.

**Investigation Classification:** Detection validated; impact undetermined.

---

## 9. Evidence and References

| Evidence | Location |
|---|---|
| Suricata EVE JSON alert | `logs/suricata/eve.json` |
| Custom Suricata rules | `suricata/rules/suricata.rules` |
| Detection validation report | `DETECTION-VALIDATION.md` |
| Elasticsearch event data | `filebeat-*` |
| Kibana monitoring dashboard | Enterprise SOC Monitoring Dashboard |

**Project:** Enterprise SOC Monitoring & Detection Lab  
**Report:** SOC Investigation Report 08  
**Detection Engine:** Suricata IDS  
**Author:** SOC Lab Analyst