# SOC Investigation Report 05 — Possible Directory Traversal

## 1. Incident Overview

| Field | Details |
|---|---|
| Alert Name | Possible directory traversal |
| Signature ID | 1000105 |
| Detection Source | Suricata IDS |
| Severity | Low (Priority 3) |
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
| Detection Rule ID | `1000105` |
| Rule Revision | `1` |
| Alert Severity | `3` |
| Flow ID | `36627667452188` |
| HTTP Method | GET |
| HTTP Status Code | `302` |
| Redirect | `login.php` |

**Initial observation:**

An HTTP GET request originating from `172.21.0.1` triggered the custom Suricata directory traversal detection rule.

The destination IP `172.21.0.2` corresponds to the DVWA container IP observed during Docker inspection.

Suricata recorded the request as allowed. The HTTP server returned a redirect to `login.php`.

## 3. Detection Analysis

**Detection Signature:**

`SOC LAB - Possible directory traversal`

**Signature ID:** `1000105`

**Detection Category:** Directory Traversal

**Configured Rule:**

```suricata
alert http any any -> any 80 (msg:"SOC LAB - Possible directory traversal"; flow:established,to_server; http.uri; content:"../"; sid:1000105; rev:1;)
```

**Rule explanation:**

- `alert http`: Generates an alert for matching HTTP traffic.
- `any any`: Matches any source IP and source port.
- `-> any 80`: Matches traffic directed to destination port 80.
- `flow:established,to_server`: Inspects established traffic travelling towards the server.
- `http.uri`: Inspects the normalised HTTP URI.
- `content:"../"`: Searches for the directory traversal pattern.
- `sid:1000105`: Identifies the custom detection signature.
- `rev:1`: Indicates the rule revision.

**Detection reasoning:**

Directory traversal attempts involve manipulating file paths to access resources outside an application's intended directory.

The request contained encoded traversal sequences in its query parameter:

```text
file=%2e%2e%2f%2e%2e%2fetc%2fpasswd
```

The decoded parameter is:

```text
../../etc/passwd
```

Suricata detected the traversal indicator using its HTTP URI inspection capability and generated an alert.

The alert confirms that the configured pattern matched the request. It does not confirm that the requested file was successfully accessed.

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

```http
GET /?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd
```

**Decoded query parameter:**

```text
../../etc/passwd
```

**Request analysis:**

The request attempted to supply a file path containing two parent-directory traversal sequences.

The target path was:

```text
/etc/passwd
```

On Unix-like systems, this file normally contains local account information.

The request was directed to the DVWA application running in the lab environment.

**User-Agent analysis:**

The recorded User-Agent was `curl/8.7.1`, indicating that the HTTP request was generated using curl rather than a browser identified by its User-Agent.

**Server response analysis:**

The server returned HTTP status `302` and redirected the request to `login.php`.

The response length was recorded as zero bytes.

This response indicates that the application redirected the request. It does not demonstrate that the requested system file was retrieved or disclosed.

## 5. Investigation Findings

Based on the available Suricata EVE JSON evidence, the following observations were established:

1. Suricata generated an alert for signature `1000105`.
2. The source IP was `172.21.0.1`.
3. The destination IP was `172.21.0.2`.
4. The destination port was `80`.
5. The HTTP request used the GET method.
6. The request contained an encoded directory traversal pattern.
7. The decoded parameter was `../../etc/passwd`.
8. The User-Agent was `curl/8.7.1`.
9. Suricata recorded the action as `allowed`.
10. The application returned HTTP status `302`.
11. The response redirected the request to `login.php`.
12. The event recorded rule revision `1` and severity `3`.

**Overlapping detection observation:**

The same HTTP request also triggered SID `1000106`:

- SID `1000105` — Possible directory traversal.
- SID `1000106` — Possible encoded directory traversal.

Both events shared the same timestamp and HTTP URI.

This demonstrates overlapping detection coverage. SID `1000105` inspected the normalised URI, while SID `1000106` inspected the raw URI for the encoded traversal sequence.

These alerts should be correlated as one observed HTTP request rather than treated as two independent attack attempts.

**Evidence source:**

`logs/suricata/eve.json`

**Validation command:**

```bash
grep '"signature_id":1000105' logs/suricata/eve.json | tail -1
```

## 6. Impact Assessment

**Potential Security Risk:** Directory traversal indicator detected; successful file access not confirmed.

If successfully exploited, a directory traversal vulnerability could allow an attacker to access files outside the application's intended directory.

Potential consequences include:

- Exposure of system configuration files.
- Disclosure of sensitive application data.
- Access to local account information.
- Exposure of credentials or application secrets, depending on file permissions.

However, the available evidence does not confirm:

- Successful access to `/etc/passwd`.
- Disclosure of local account information.
- Access to restricted files.
- Successful exploitation of the application.
- Compromise of the DVWA container.

The HTTP `302` redirect to `login.php` does not independently establish whether the application processed or rejected the requested file path.

## 7. Recommended Analyst Actions

If this alert occurred in a production environment, the following actions would be appropriate:

1. **Validate the source:** Identify the system or user associated with source IP `172.21.0.1`.
2. **Correlate related alerts:** Review SID `1000106` because it detected the same request through raw URI inspection.
3. **Review application logs:** Examine application logs to determine how the supplied file parameter was processed.
4. **Validate file access:** Check whether the application attempted to access `/etc/passwd` or any other restricted resource.
5. **Inspect application code:** Review file-handling functions for unsafe path construction.
6. **Implement path validation:** Restrict file access to approved directories and validate resolved file paths.
7. **Apply least privilege:** Ensure the web application runs with only the filesystem permissions it requires.
8. **Escalate if necessary:** Refer confirmed unauthorised file access to the incident response team.

These are recommended investigation actions and have not been recorded as completed actions in this lab.

## 8. Final Analyst Conclusion

Suricata successfully detected a possible directory traversal request using custom signature `1000105`.

The request originated from `172.21.0.1` and targeted the DVWA application at `172.21.0.2` on port `80`.

The HTTP GET request contained the encoded path:

`../../etc/passwd`

The event was recorded with Low priority (3), rule revision `1`, and action `allowed`.

The application returned HTTP status `302` and redirected the request to `login.php`.

The same HTTP request also triggered SID `1000106`, demonstrating overlapping detection coverage between normalised URI inspection and raw URI inspection.

The available evidence confirms that the traversal pattern was detected. However, it does not establish whether the requested system file was successfully accessed.

**Final Assessment:** Possible directory traversal detected. Successful file access not confirmed.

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
**Report:** SOC Investigation Report 05  
**Detection Engine:** Suricata IDS  
**Author:** SOC Lab Analyst