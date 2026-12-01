# SOC Investigation Report 01 — SQL Injection

## 1. Incident Overview

| Field | Details |
|---|---|
| Alert Name | Possible UNION-based SQL Injection |
| Signature ID | 1000101 |
| Detection Source | Suricata IDS |
| Severity | High (Priority 1) |
| Timestamp | 20 November 2026, 16:26:08 UTC |
| Event Type | Network Security Alert |
| Investigation Status | Under Investigation |
| Environment | Enterprise SOC Monitoring & Detection Lab |

## 2. Alert Details

The following information was extracted from the Suricata EVE JSON event.

| Field | Details |
|---|---|
| Source IP | `172.21.0.1` |
| Source Port | `63442` |
| Destination IP | `172.21.0.3` |
| Destination Port | `80` |
| Network Protocol | TCP |
| Application Protocol | HTTP |
| IP Version | IPv4 |
| Suricata Action | Allowed |
| Detection Rule ID | `1000101` |
| Rule Revision | `2` |

**Initial observation:**

An HTTP request originating from `172.21.0.1` triggered the custom Suricata rule for possible UNION-based SQL injection.

Suricata recorded the event but did not block the traffic. The alert action was `allowed`.

**Network attribution note:**

The destination IP recorded in this historical event was `172.21.0.3`. The current DVWA container IP was subsequently observed as `172.21.0.2`. The historical container-to-IP mapping has not yet been verified, so the destination should not be conclusively attributed to DVWA based on the current IP alone.

## 3. Detection Analysis

**Detection Signature:**

`SOC LAB - Possible UNION-based SQL injection`

**Signature ID:** `1000101`

**Configured Rule:**

```suricata
alert http any any -> any 80 (msg:"SOC LAB - Possible UNION-based SQL injection"; flow:established,to_server; http.uri; content:"union"; nocase; content:"select"; nocase; priority:1; sid:1000101; rev:2;)
```

**Rule explanation:**

- `alert http`: Generates an alert for matching HTTP traffic.
- `any any`: Matches traffic from any source IP and source port.
- `-> any 80`: Matches traffic directed to destination port 80.
- `flow:established,to_server`: Checks established traffic travelling towards the server.
- `http.uri`: Inspects the HTTP URI.
- `content:"union"`: Searches for the UNION keyword.
- `content:"select"`: Searches for the SELECT keyword.
- `nocase`: Makes the content matching case-insensitive.
- `priority:1`: Assigns the rule High priority.
- `sid:1000101`: Identifies the custom detection signature.
- `rev:2`: Indicates the current rule revision.

**Detection reasoning:**

The rule triggered because the HTTP URI contained both `UNION` and `SELECT` indicators.

These keywords are commonly associated with UNION-based SQL injection attempts, where an attacker may attempt to manipulate a database query by combining results from another SELECT statement.

The detection identifies a suspicious request pattern. It does not independently confirm that the database executed the injected query.

## 4. HTTP Traffic Analysis

The following HTTP information was recorded by Suricata.

| Field | Observed Value |
|---|---|
| HTTP Method | GET |
| HTTP Hostname | `localhost` |
| HTTP Port | `8080` |
| User-Agent | `curl/8.7.1` |
| HTTP Protocol | HTTP/1.1 |
| HTTP Status Code | `302` |
| Redirect | `../../login.php` |
| Content Type | `text/html` |

**Observed HTTP Request:**

```http
GET /vulnerabilities/sqli/?id=1+UNION+SELECT+1%2c2&Submit=Submit
```

**Request analysis:**

- The request used the HTTP GET method.
- The requested endpoint was `/vulnerabilities/sqli/`.
- The `id` parameter contained `1 UNION SELECT 1,2`.
- The `%2c` sequence represents a URL-encoded comma.
- The request contained SQL keywords that matched the custom Suricata signature.

**Server response analysis:**

The server returned HTTP status `302`, indicating a redirect.

The recorded redirect destination was:

`../../login.php`

This response does not establish whether the SQL injection attempt was successful.

## 5. Investigation Findings

Based on the available EVE JSON evidence, the following observations were established:

1. Suricata generated an alert for signature `1000101`.
2. The request originated from source IP `172.21.0.1`.
3. The request was directed to destination IP `172.21.0.3` on port 80.
4. The HTTP URI contained UNION and SELECT indicators.
5. The request used the GET method.
6. The User-Agent was `curl/8.7.1`.
7. Suricata recorded the action as `allowed`.
8. The HTTP server returned a `302` redirect to `../../login.php`.

**Evidence source:**

`logs/suricata/eve.json`

**Validation command:**

```bash
grep '"signature_id":1000101' logs/suricata/eve.json | tail -1
```

The command retrieves the most recent EVE JSON event matching the custom detection signature.

## 6. Impact Assessment

**Potential Security Risk: High**

UNION-based SQL injection attempts can potentially allow an attacker to manipulate database queries and retrieve unauthorised information if an application is vulnerable.

However, the available evidence does not confirm:

- Successful SQL injection.
- Execution of an altered database query.
- Unauthorised database access.
- Exposure or extraction of sensitive information.
- Compromise of the application or underlying server.

The HTTP `302` response indicates that the server redirected the request. Further application and database-level evidence would be required to establish the actual impact.

## 7. Recommended Analyst Actions

If this alert occurred in a production environment, the following actions would be appropriate:

1. **Validate the source:** Identify the system or user associated with the source IP address.
2. **Review related events:** Search for additional suspicious requests from the same source.
3. **Inspect HTTP activity:** Examine other requests targeting SQL-related application endpoints.
4. **Review application logs:** Check whether the application recorded SQL errors, unusual queries or authentication failures.
5. **Review database logs:** Look for unexpected query execution or unusual database access.
6. **Check application security:** Verify that database queries use parameterised statements and appropriate input validation.
7. **Escalate if necessary:** Refer confirmed or potentially successful exploitation to the appropriate incident response team.

These are recommended investigation actions, not actions confirmed as completed in this lab.

## 8. Final Analyst Conclusion

Suricata successfully detected a suspicious HTTP request containing UNION-based SQL injection indicators using custom signature `1000101`.

The event was recorded in EVE JSON with High priority (1). The request was allowed by Suricata, and the HTTP server returned a `302` redirect to the login page.

The available network evidence confirms that the detection rule matched the request. However, it does not establish successful SQL injection, database compromise or sensitive data exposure.

**Final Assessment:** Suspicious SQL injection indicator detected. Successful exploitation not confirmed.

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
**Report:** SOC Investigation Report 01  
**Detection Engine:** Suricata IDS  
**Author:** SOC Lab Analyst