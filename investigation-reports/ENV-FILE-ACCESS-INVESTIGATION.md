# SOC Investigation Report 09 — Sensitive .env File Access Attempt

## 1. Incident Overview

| Field | Details |
|---|---|
| Alert Name | Sensitive .env file access attempt |
| Signature ID | 1000109 |
| Detection Source | Suricata IDS |
| Severity | Low (Priority 3) |
| Timestamp | 25 November 2026, 16:41:26 UTC |
| Event Type | Network Security Alert |
| Investigation Status | Detection Validated |
| Environment | Enterprise SOC Monitoring & Detection Lab |

## 2. Alert Details

The following information was extracted from the Suricata EVE JSON event.

| Field | Details |
|---|---|
| Source IP | `172.21.0.1` |
| Source Port | `65040` |
| Destination IP | `172.21.0.2` |
| Destination Port | `80` |
| Network Protocol | TCP |
| Application Protocol | HTTP |
| IP Version | IPv4 |
| Suricata Action | Allowed |
| Detection Rule ID | `1000109` |
| Rule Revision | `1` |
| Alert Severity | `3` |
| Flow ID | `1857894118610322` |
| HTTP Method | GET |
| Requested URI | `/.env` |
| HTTP Status Code | `404` |
| Response Length | `279` bytes |

**Initial observation:**

An HTTP GET request originating from `172.21.0.1` attempted to access the `/.env` path on the DVWA application.

The destination IP `172.21.0.2` corresponds to the DVWA container IP observed during Docker inspection.

Suricata detected the request using the custom sensitive-file access detection signature.

The application returned HTTP status `404`, indicating that the requested resource was not found.

## 3. Detection Analysis

**Detection Signature:**

`SOC LAB - Sensitive .env file access attempt`

**Signature ID:** `1000109`

**Detection Category:** Sensitive File Access / Web Reconnaissance

**Configured Rule:**

```suricata
alert http any any -> any 80 (msg:"SOC LAB - Sensitive .env file access attempt"; flow:established,to_server; http.uri; content:".env"; nocase; sid:1000109; rev:1;)
```

**Rule explanation:**

- `alert http`: Generates an alert for matching HTTP traffic.
- `any any`: Matches any source IP and source port.
- `-> any 80`: Matches traffic directed to destination port 80.
- `flow:established,to_server`: Inspects established traffic travelling towards the server.
- `http.uri`: Inspects the HTTP URI.
- `content:".env"`: Searches for the `.env` string.
- `nocase`: Makes content matching case-insensitive.
- `sid:1000109`: Identifies the custom detection signature.
- `rev:1`: Indicates the rule revision.

**Detection reasoning:**

Environment files commonly contain application configuration values, which may include database connection details, API credentials, application secrets and other sensitive information.

The request targeted the path `/.env`.

The custom Suricata rule inspected the HTTP URI, identified the `.env` indicator and generated an alert.

This detection can help identify attempts to access potentially exposed configuration files.

The signature confirms that the configured URI pattern matched. It does not confirm that the file existed or that sensitive information was disclosed.

## 4. HTTP Traffic Analysis

The following HTTP metadata was recorded by Suricata.

| Field | Observed Value |
|---|---|
| HTTP Method | GET |
| HTTP Hostname | `localhost` |
| HTTP Port | `8080` |
| User-Agent | `curl/8.7.1` |
| HTTP Protocol | HTTP/1.1 |
| Requested URI | `/.env` |
| HTTP Status Code | `404` |
| Response Length | `279` bytes |

**Observed HTTP Request:**

```http
GET /.env
```

**Request analysis:**

The request attempted to retrieve a file named `.env` from the web server's root path.

Files with this name are commonly used to store environment-specific application configuration.

Depending on the application, such files may contain sensitive information, including:

- Database credentials.
- API keys.
- Application secrets.
- Service connection details.
- Environment configuration values.

**User-Agent analysis:**

The recorded User-Agent was `curl/8.7.1`, indicating that the request was generated using curl rather than a browser identified by its User-Agent.

**Server response analysis:**

The server returned HTTP status `404` (Not Found).

The response length was recorded as `279` bytes.

This indicates that the requested resource was not found at the requested URL according to the HTTP response.

The available evidence does not establish whether an equivalent configuration file exists elsewhere or whether any sensitive information was exposed.

## 5. Investigation Findings

Based on the available Suricata EVE JSON evidence, the following observations were established:

1. Suricata generated an alert for signature `1000109`.
2. The source IP was `172.21.0.1`.
3. The destination IP was `172.21.0.2`.
4. The destination port was `80`.
5. The HTTP request used the GET method.
6. The requested URI was `/.env`.
7. The User-Agent was `curl/8.7.1`.
8. Suricata recorded the action as `allowed`.
9. The application returned HTTP status `404`.
10. The response length was `279` bytes.
11. The event recorded rule revision `1` and severity `3`.

**Detection observation:**

The custom signature successfully identified an HTTP request containing the `.env` path.

This validates that the detection rule can identify requests targeting the configured sensitive-file indicator.

The HTTP `404` response indicates that the requested resource was not found at that path. The available event does not establish successful file retrieval or sensitive information disclosure.

**Evidence source:**

`logs/suricata/eve.json`

**Validation command:**

```bash
grep '"signature_id":1000109' logs/suricata/eve.json | tail -1
```

## 6. Impact Assessment

**Potential Security Risk:** Sensitive configuration file access attempt detected; information disclosure not confirmed.

If an exposed `.env` file were successfully retrieved, it could disclose sensitive application configuration and credentials.

Potential consequences include:

- Exposure of database credentials.
- Disclosure of API keys and application secrets.
- Unauthorised access to connected services.
- Further application compromise.
- Unauthorised access to sensitive information.

However, the available evidence does not confirm:

- Successful retrieval of a `.env` file.
- Exposure of database credentials.
- Disclosure of API keys or application secrets.
- Unauthorised access to connected services.
- Compromise of the DVWA application.

The HTTP `404` response does not demonstrate successful file access.

## 7. Recommended Analyst Actions

If this alert occurred in a production environment, the following actions would be appropriate:

1. **Validate the source:** Identify the system or user associated with source IP `172.21.0.1`.
2. **Review related requests:** Search for additional sensitive-file access attempts from the same source.
3. **Inspect web server logs:** Examine access and error logs for repeated requests targeting configuration files.
4. **Verify file exposure:** Confirm that environment files are not accessible through the public web root.
5. **Review web server configuration:** Ensure sensitive configuration files are explicitly denied through appropriate access controls.
6. **Protect secrets:** Store credentials securely and avoid exposing configuration files through the web application.
7. **Rotate credentials if exposed:** Revoke and replace any credentials confirmed to have been disclosed.
8. **Escalate if necessary:** Refer confirmed sensitive information exposure to the incident response team.

These are recommended investigation actions and have not been recorded as completed actions in this lab.

## 8. Final Analyst Conclusion

Suricata successfully detected an attempt to access a sensitive `.env` file using custom signature `1000109`.

The request originated from `172.21.0.1` and targeted the DVWA application at `172.21.0.2` on port `80`.

The HTTP GET request targeted:

`/.env`

The event was recorded with Low priority (3), rule revision `1`, and action `allowed`.

The application returned HTTP status `404` with a response length of `279` bytes.

The available evidence confirms that the sensitive-file access indicator was detected. However, it does not establish that the requested file was retrieved or that sensitive configuration information was disclosed.

**Final Assessment:** Sensitive `.env` file access attempt detected. Information disclosure not confirmed.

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
**Report:** SOC Investigation Report 09  
**Detection Engine:** Suricata IDS  
**Author:** SOC Lab Analyst
