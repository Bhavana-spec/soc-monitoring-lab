# SOC Investigation Report 07 — Possible Command Injection Indicator

## 1. Incident Overview

| Field | Details |
|---|---|
| Alert Name | Possible command injection indicator |
| Signature ID | 1000107 |
| Detection Source | Suricata IDS |
| Severity | Low (Priority 3) |
| Timestamp | 25 November 2026, 16:40:17 UTC |
| Event Type | Network Security Alert |
| Investigation Status | Detection Validated |
| Environment | Enterprise SOC Monitoring & Detection Lab |

## 2. Alert Details

The following information was extracted from the Suricata EVE JSON event.

| Field | Details |
|---|---|
| Source IP | `172.21.0.1` |
| Source Port | `56596` |
| Destination IP | `172.21.0.2` |
| Destination Port | `80` |
| Network Protocol | TCP |
| Application Protocol | HTTP |
| IP Version | IPv4 |
| Suricata Action | Allowed |
| Detection Rule ID | `1000107` |
| Rule Revision | `2` |
| Alert Severity | `3` |
| Flow ID | `424779040611910` |
| HTTP Method | GET |
| HTTP Status Code | `302` |
| Redirect | `login.php` |

**Initial observation:**

An HTTP GET request originating from `172.21.0.1` triggered the custom Suricata signature for a possible command-injection indicator.

The destination IP `172.21.0.2` corresponds to the DVWA container IP observed during Docker inspection.

Suricata recorded the request as allowed. The application returned an HTTP redirect to `login.php`.

## 3. Detection Analysis

**Detection Signature:**

`SOC LAB - Possible command injection indicator`

**Signature ID:** `1000107`

**Detection Category:** Command Injection

**Configured Rule:**

```suricata
alert http any any -> any 80 (msg:"SOC LAB - Possible command injection indicator"; flow:established,to_server; http.uri; content:"whoami"; nocase; sid:1000107; rev:2;)
```

**Rule explanation:**

- `alert http`: Generates an alert for matching HTTP traffic.
- `any any`: Matches any source IP and source port.
- `-> any 80`: Matches traffic directed to destination port 80.
- `flow:established,to_server`: Inspects established traffic travelling towards the server.
- `http.uri`: Inspects the HTTP URI.
- `content:"whoami"`: Searches for the string `whoami`.
- `nocase`: Makes content matching case-insensitive.
- `sid:1000107`: Identifies the custom detection signature.
- `rev:2`: Indicates the current rule revision.

**Detection reasoning:**

The request contained the string `whoami` in its query parameter.

The `whoami` command is commonly available on Unix-like systems and can display the username associated with a process.

If an application passes untrusted input to an operating-system shell without appropriate validation, command injection may be possible.

Suricata identified the configured string and generated an alert.

The signature detects the presence of the indicator. It does not establish that the application passed the value to a shell or executed an operating-system command.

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
GET /?cmd=whoami
```

**Query parameter:**

```text
cmd=whoami
```

**Request analysis:**

The request supplied `whoami` as the value of the `cmd` query parameter.

The parameter name suggests that the endpoint may be intended to accept command-related input. However, the available HTTP event does not establish how the application processes that input.

**User-Agent analysis:**

The recorded User-Agent was `curl/8.7.1`, indicating that the HTTP request was generated using curl rather than a browser identified by its User-Agent.

**Server response analysis:**

The application returned HTTP status `302` and redirected the request to `login.php`.

The response length was recorded as zero bytes.

The redirect does not establish whether the supplied value was processed or executed by the application.

## 5. Investigation Findings

Based on the available Suricata EVE JSON evidence, the following observations were established:

1. Suricata generated an alert for signature `1000107`.
2. The source IP was `172.21.0.1`.
3. The destination IP was `172.21.0.2`.
4. The destination port was `80`.
5. The HTTP request used the GET method.
6. The request contained the query parameter `cmd=whoami`.
7. The User-Agent was `curl/8.7.1`.
8. Suricata recorded the action as `allowed`.
9. The application returned HTTP status `302`.
10. The response redirected the request to `login.php`.
11. The event recorded rule revision `2` and severity `3`.

**Detection observation:**

The custom signature successfully identified the `whoami` string in the HTTP URI.

This validates that the detection rule can identify the configured command-injection indicator in an HTTP request.

However, the event does not contain evidence of operating-system command execution or command output.

**Evidence source:**

`logs/suricata/eve.json`

**Validation command:**

```bash
grep '"signature_id":1000107' logs/suricata/eve.json | tail -1
```

## 6. Impact Assessment

**Potential Security Risk:** Command-injection indicator detected; command execution not confirmed.

If successfully exploited, an operating-system command injection vulnerability could allow an attacker to execute commands with the privileges of the vulnerable application process.

Potential consequences include:

- Unauthorised command execution.
- Exposure of system information.
- Unauthorised file access or modification.
- Application or system compromise.
- Further access within the environment, depending on process privileges.

However, the available evidence does not confirm:

- Successful execution of `whoami`.
- Execution of any operating-system command.
- Access to sensitive files.
- Unauthorised modification of system resources.
- Compromise of the DVWA container.

The presence of the string `whoami` in the HTTP URI is not proof of command execution.

## 7. Recommended Analyst Actions

If this alert occurred in a production environment, the following actions would be appropriate:

1. **Validate the source:** Identify the system or user associated with source IP `172.21.0.1`.
2. **Review application logs:** Examine application logs to determine how the `cmd` parameter was processed.
3. **Inspect application code:** Review whether user-controlled input is passed to shell commands or operating-system processes.
4. **Validate execution:** Check application and system evidence for actual command execution.
5. **Apply input validation:** Reject unexpected or unauthorised input.
6. **Avoid shell execution:** Use safer application interfaces instead of constructing shell commands from user input.
7. **Apply least privilege:** Restrict the permissions of application processes.
8. **Escalate if necessary:** Refer confirmed command execution or application compromise to the incident response team.

These are recommended investigation actions and have not been recorded as completed actions in this lab.

## 8. Final Analyst Conclusion

Suricata successfully detected a possible command-injection indicator using custom signature `1000107`.

The request originated from `172.21.0.1` and targeted the DVWA application at `172.21.0.2` on port `80`.

The HTTP GET request contained the query parameter:

`cmd=whoami`

The event was recorded with Low priority (3), rule revision `2`, and action `allowed`.

The application returned HTTP status `302` and redirected the request to `login.php`.

The available evidence confirms that the configured command-injection indicator was detected. However, it does not establish whether the application executed the supplied value as an operating-system command.

**Final Assessment:** Possible command-injection indicator detected. Command execution not confirmed.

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
**Report:** SOC Investigation Report 07  
**Detection Engine:** Suricata IDS  
**Author:** SOC Lab Analyst