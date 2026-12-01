# SOC Investigation Report 06 — Encoded Directory Traversal

## 1. Incident Overview

| Field | Details |
|---|---|
| Alert Name | Possible encoded directory traversal |
| Signature ID | 1000106 |
| Detection Source | Suricata IDS |
| Severity | Medium (Priority 2) |
| Timestamp | 25 November 2026, 16:39:28 UTC |
| Event Type | Network Security Alert |
| Investigation Status | Detection Validated |
| Environment | Enterprise SOC Monitoring & Detection Lab |

## 2. Alert Details

The following information was extracted from the Suricata EVE JSON event.

| Field | Details |
|---|---|
| Source IP | `172.21.0.1` |
| Source Port | `64540` |
| Destination IP | `172.21.0.2` |
| Destination Port | `80` |
| Network Protocol | TCP |
| Application Protocol | HTTP |
| IP Version | IPv4 |
| Suricata Action | Allowed |
| Detection Rule ID | `1000106` |
| Rule Revision | `2` |
| Alert Severity | `2` |
| Flow ID | `36627667452188` |
| HTTP Method | GET |
| HTTP Status Code | `302` |
| Redirect | `login.php` |

**Initial observation:**

An HTTP GET request originating from `172.21.0.1` triggered the custom Suricata signature for possible encoded directory traversal.

The destination IP `172.21.0.2` corresponds to the DVWA container IP observed during Docker inspection.

Suricata recorded the traffic as allowed. The application returned an HTTP redirect to `login.php`.

## 3. Detection Analysis

**Detection Signature:**

`SOC LAB - Possible encoded directory traversal`

**Signature ID:** `1000106`

**Detection Category:** Encoded Directory Traversal

**Configured Rule:**

```suricata id="3y9aqr"
alert http any any -> any 80 (msg:"SOC LAB - Possible encoded directory traversal"; flow:established,to_server; http.uri.raw; content:"%2e%2e%2f"; nocase; priority:2; sid:1000106; rev:2;)
```

**Rule explanation:**

- `alert http`: Generates an alert for matching HTTP traffic.
- `any any`: Matches any source IP and source port.
- `-> any 80`: Matches traffic directed to destination port 80.
- `flow:established,to_server`: Inspects established traffic travelling towards the server.
- `http.uri.raw`: Inspects the raw HTTP URI.
- `content:"%2e%2e%2f"`: Searches for the URL-encoded `../` traversal sequence.
- `nocase`: Makes content matching case-insensitive.
- `priority:2`: Assigns Medium priority.
- `sid:1000106`: Identifies the custom detection signature.
- `rev:2`: Indicates the current rule revision.

**Detection reasoning:**

Directory traversal attempts can use URL encoding to represent path characters.

The encoded sequence `%2e%2e%2f` represents `../`.

The rule uses `http.uri.raw` to inspect the original encoded URI and identify this sequence.

This provides an additional detection opportunity when suspicious path characters are URL-encoded.

The alert confirms that the configured pattern matched the request. It does not confirm successful access to the requested file.

## 4. HTTP Traffic Analysis

The following HTTP metadata was recorded by Suricata.

| Field | Observed Value |
|---|---|
| HTTP Method | GET |
| HTTP Hostname | `localhost` |
| HTTP Port | `8080` |
| User-Agent | `curl/8.7.1` |
| HTTP Protocol | HTTP/1.1 |
| HTTP Status Code | `302` |
| Redirect | `login.php` |
| Response Length | `0` bytes |

**Observed HTTP Request:**

```http id="xjknql"
GET /?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd
```

**Decoded query parameter:**

```text id="ufad8z"
../../etc/passwd
```

**Encoding analysis:**

| Encoded Value | Decoded Character |
|---|---|
| `%2e` | `.` |
| `%2f` | `/` |

The repeated encoded sequence represents two parent-directory traversal operations.

The requested path resolves syntactically to:

```text id="l2gv3f"
/etc/passwd
```

On Unix-like systems, this file normally contains local account information.

**User-Agent analysis:**

The request identified `curl/8.7.1` as its User-Agent. This indicates that the request was generated using curl rather than a browser identified by its User-Agent.

**Server response analysis:**

The application returned HTTP status `302` and redirected the request to `login.php`.

The response length was recorded as zero bytes.

This indicates that the application returned a redirect response. It does not establish whether the requested file was accessed or disclosed.

## 5. Investigation Findings

Based on the available Suricata EVE JSON evidence, the following observations were established:

1. Suricata generated an alert for signature `1000106`.
2. The source IP was `172.21.0.1`.
3. The destination IP was `172.21.0.2`.
4. The destination port was `80`.
5. The HTTP request used the GET method.
6. The request contained URL-encoded directory traversal sequences.
7. The decoded parameter was `../../etc/passwd`.
8. The User-Agent was `curl/8.7.1`.
9. Suricata recorded the action as `allowed`.
10. The application returned HTTP status `302`.
11. The response redirected the request to `login.php`.
12. The event recorded rule revision `2` and severity `2`.

**Overlapping detection observation:**

The same HTTP request also triggered SID `1000105`:

- SID `1000105` — Possible directory traversal.
- SID `1000106` — Possible encoded directory traversal.

Both alerts share:

- The same timestamp.
- The same flow ID.
- The same source and destination IP addresses.
- The same source and destination ports.
- The same HTTP request URI.

This demonstrates overlapping detection coverage between normalised URI inspection and raw URI inspection.

The two alerts should therefore be correlated as one observed HTTP request rather than treated as two independent attack attempts.

**Evidence source:**

`logs/suricata/eve.json`

**Validation command:**

```bash id="7f7yqa"
grep '"signature_id":1000106' logs/suricata/eve.json | tail -1
```

## 6. Impact Assessment

**Potential Security Risk:** Encoded directory traversal indicator detected; successful file access not confirmed.

If successfully exploited, directory traversal vulnerabilities could allow an attacker to access files outside an application's intended directory.

Potential consequences include:

- Exposure of system configuration files.
- Disclosure of local account information.
- Exposure of application credentials or secrets.
- Access to sensitive application resources.
- Unauthorised information disclosure.

However, the available evidence does not confirm:

- Successful access to `/etc/passwd`.
- Disclosure of local account information.
- Successful exploitation of the application.
- Access to restricted files.
- Compromise of the DVWA container.

The HTTP `302` redirect does not independently establish whether the requested file was accessed.

## 7. Recommended Analyst Actions

If this alert occurred in a production environment, the following actions would be appropriate:

1. **Validate the source:** Identify the system or user associated with source IP `172.21.0.1`.
2. **Correlate related alerts:** Review SID `1000105` because it detected the same request through normalised URI inspection.
3. **Review application logs:** Examine application logs to determine how the encoded file parameter was processed.
4. **Validate file access:** Determine whether the application attempted to access `/etc/passwd` or another restricted resource.
5. **Inspect application code:** Review file-handling functions for unsafe path construction.
6. **Implement path validation:** Restrict file access to approved directories and validate resolved file paths.
7. **Apply least privilege:** Ensure the web application runs with only the filesystem permissions it requires.
8. **Escalate if necessary:** Refer confirmed unauthorised file access to the incident response team.

These are recommended investigation actions and have not been recorded as completed actions in this lab.

## 8. Final Analyst Conclusion

Suricata successfully detected an encoded directory traversal indicator using custom signature `1000106`.

The request originated from `172.21.0.1` and targeted the DVWA application at `172.21.0.2` on port `80`.

The HTTP GET request contained the encoded path:

`../../etc/passwd`

The event was recorded with Medium priority (2), rule revision `2`, and action `allowed`.

The application returned HTTP status `302` and redirected the request to `login.php`.

The same HTTP request also triggered SID `1000105`, demonstrating overlapping detection coverage between normalised URI inspection and raw URI inspection.

The available evidence confirms that the encoded traversal pattern was detected. However, it does not establish whether the requested system file was successfully accessed.

**Final Assessment:** Encoded directory traversal detected. Successful file access not confirmed.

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
**Report:** SOC Investigation Report 06  
**Detection Engine:** Suricata IDS  
**Author:** SOC Lab Analyst