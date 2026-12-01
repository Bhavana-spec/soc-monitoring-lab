# SOC Investigation Report 02 — Time-Based SQL Injection

## 1. Incident Overview

| Field | Details |
|---|---|
| Alert Name | Possible time-based SQL injection |
| Signature ID | 1000102 |
| Detection Source | Suricata IDS |
| Severity | Low (Priority 3) |
| Timestamp | 19 November 2026, 23:29:33 UTC |
| Event Type | Network Security Alert |
| Investigation Status | Detection Validated |
| Environment | Enterprise SOC Monitoring & Detection Lab |

## 2. Alert Details

The following information was extracted from the Suricata EVE JSON event.

| Field | Details |
|---|---|
| Source IP | `172.21.0.1` |
| Source Port | `61700` |
| Destination IP | `172.21.0.2` |
| Destination Port | `80` |
| Network Protocol | TCP |
| Application Protocol | HTTP |
| IP Version | IPv4 |
| Suricata Action | Allowed |
| Detection Rule ID | `1000102` |
| Rule Revision | `1` |
| Alert Severity | `3` |

**Initial observation:**

An HTTP request originating from `172.21.0.1` triggered the custom Suricata signature for possible time-based SQL injection.

The destination IP was `172.21.0.2`, which matches the DVWA container IP observed during our Docker inspection.

Suricata detected the suspicious request but did not block it. The recorded action was `allowed`.

## 3. Detection Analysis

**Detection Signature:**

`SOC LAB - Possible time-based SQL injection`

**Signature ID:** `1000102`

**Detection category:** SQL Injection

**Detection reasoning:**

The custom detection rule looks for SQL functions commonly associated with time-based injection testing, including `SLEEP()` and `BENCHMARK()`.

The recorded HTTP URI contained the `SLEEP()` function indicator, which matched the detection pattern.

Time-based SQL injection is a technique in which an attacker attempts to influence database response timing through injected SQL expressions. A noticeable delay may provide information about whether a database condition or query was executed.

The alert establishes that the request contained a suspicious indicator. It does not establish that the database executed the function.

**Rule revision note:** The historical EVE event records revision `1` and severity `3`. These are the values recorded when this event occurred. They should not be replaced with values from a subsequently modified version of the rule.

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
| Redirect | `../../login.php` |
| Content Type | `text/html` |

**Observed HTTP Request:**

```http
GET /vulnerabilities/sqli/?id=1+AND+SLEEP%280%29
```

**Request analysis:**

The request contained the following parameter:

```sql
1 AND SLEEP(0)
```

- `1` represents the initial parameter value.
- `AND` is a SQL logical operator.
- `SLEEP()` is a database function commonly associated with time-based SQL injection testing.
- `%28` represents an opening parenthesis in URL encoding.
- `%29` represents a closing parenthesis in URL encoding.
- `SLEEP(0)` specifies a zero-second delay.

The request therefore contained an indicator associated with time-based SQL injection testing.

**Server response analysis:**

The server returned HTTP status `302`, indicating a redirect to:

`../../login.php`

The response does not establish whether the database executed the supplied expression.

Additionally, because the supplied delay was zero seconds, this test does not demonstrate a measurable database response delay.

## 5. Investigation Findings

Based on the available Suricata EVE JSON evidence, the following observations were established:

1. Suricata generated an alert for signature `1000102`.
2. The source IP was `172.21.0.1`.
3. The destination IP was `172.21.0.2`.
4. The destination port was `80`.
5. The HTTP request used the GET method.
6. The URI contained the `SLEEP(0)` indicator.
7. The User-Agent was `curl/8.7.1`.
8. Suricata recorded the action as `allowed`.
9. The HTTP server returned a `302` redirect to `../../login.php`.
10. The event recorded rule revision `1` and severity `3`.

**Evidence source:**

`logs/suricata/eve.json`

**Validation command:**

```bash
grep '"signature_id":1000102' logs/suricata/eve.json | tail -1
```

This command retrieves the most recent EVE JSON event matching the custom detection signature.

## 6. Impact Assessment

**Potential Security Risk:** SQL injection indicators detected; actual impact undetermined.

Time-based SQL injection can potentially be used to infer database behaviour through differences in response times. If successfully exploited, it may expose information or allow unauthorised database operations.

However, the available evidence does not confirm:

- Successful SQL injection.
- Execution of the `SLEEP()` function by the database.
- A measurable response delay.
- Unauthorised database access.
- Exposure or extraction of sensitive information.
- Compromise of the web application or underlying server.

The HTTP `302` response provides request-response context but is insufficient to establish the result of the attempted database operation.

## 7. Recommended Analyst Actions

If this alert occurred in a production environment, the following actions would be appropriate:

1. **Validate the source:** Identify the system or user associated with source IP `172.21.0.1`.
2. **Review related alerts:** Search for other SQL injection indicators originating from the same source.
3. **Inspect application logs:** Examine application logs for SQL errors, unusual parameter values and unexpected requests.
4. **Review database activity:** Check database logs for suspicious query execution and unusual response times.
5. **Compare response timing:** Investigate whether repeated requests produce unusual and consistent response delays.
6. **Review application security:** Verify the use of parameterised queries and appropriate input validation.
7. **Escalate if necessary:** Refer evidence of successful exploitation to the incident response team.

These are recommended investigation actions and have not been recorded as completed actions in this lab.

## 8. Final Analyst Conclusion

Suricata successfully detected a suspicious HTTP request containing a `SLEEP()` function indicator using custom signature `1000102`.

The request originated from `172.21.0.1` and was directed to `172.21.0.2` on port `80`.

The event was recorded with severity `3` (Low), rule revision `1`, and action `allowed`. The HTTP server returned a `302` redirect to the login page.

The available evidence confirms that the custom detection signature matched the request. However, the supplied `SLEEP(0)` expression does not demonstrate a measurable delay, and there is no evidence confirming successful database execution or exploitation.

**Final Assessment:** Possible time-based SQL injection indicator detected. Successful exploitation not confirmed.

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
**Report:** SOC Investigation Report 02  
**Detection Engine:** Suricata IDS  
**Author:** SOC Lab Analyst