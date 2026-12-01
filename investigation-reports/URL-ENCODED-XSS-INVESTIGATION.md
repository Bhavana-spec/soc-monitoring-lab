# SOC Investigation Report 04 — URL-Encoded XSS

## 1. Incident Overview

| Field | Details |
|---|---|
| Alert Name | Possible URL-encoded XSS |
| Signature ID | 1000104 |
| Detection Source | Suricata IDS |
| Severity | Medium (Priority 2) |
| Timestamp | 25 November 2026, 16:17:56 UTC |
| Event Type | Network Security Alert |
| Investigation Status | Detection Validated |
| Environment | Enterprise SOC Monitoring & Detection Lab |

## 2. Alert Details

The following information was extracted from the Suricata EVE JSON event.

| Field | Details |
|---|---|
| Source IP | `172.21.0.1` |
| Source Port | `60678` |
| Destination IP | `172.21.0.2` |
| Destination Port | `80` |
| Network Protocol | TCP |
| Application Protocol | HTTP |
| IP Version | IPv4 |
| Suricata Action | Allowed |
| Detection Rule ID | `1000104` |
| Rule Revision | `2` |
| Alert Severity | `2` |
| Flow ID | `1383295515929665` |

**Initial observation:**

An HTTP GET request originating from `172.21.0.1` triggered the custom Suricata signature for possible URL-encoded XSS.

The destination IP `172.21.0.2` corresponds to the DVWA container IP observed during Docker inspection.

Suricata detected the suspicious request but did not block the traffic. The recorded action was `allowed`.

## 3. Detection Analysis

**Detection Signature:**

`SOC LAB - Possible URL-encoded XSS`

**Signature ID:** `1000104`

**Detection Category:** Cross-Site Scripting (XSS)

**Configured Rule:**

```suricata
alert http any any -> any 80 (msg:"SOC LAB - Possible URL-encoded XSS"; flow:established,to_server; http.uri.raw; content:"%3cscript"; nocase; priority:2; sid:1000104; rev:2;)
```

**Rule explanation:**

- `alert http`: Generates an alert for matching HTTP traffic.
- `any any`: Matches any source IP and source port.
- `-> any 80`: Matches traffic directed to destination port 80.
- `flow:established,to_server`: Inspects established traffic travelling towards the server.
- `http.uri.raw`: Inspects the raw HTTP URI.
- `content:"%3cscript"`: Searches for the URL-encoded script opening tag indicator.
- `nocase`: Makes content matching case-insensitive.
- `priority:2`: Assigns Medium priority.
- `sid:1000104`: Identifies the custom detection signature.
- `rev:2`: Indicates the current rule revision.

**Detection reasoning:**

The request contained a URL-encoded JavaScript script tag in its HTTP URI.

The rule inspected the raw URI and identified the encoded script indicator `%3cscript`, triggering the alert.

This provides an additional detection opportunity for encoded XSS indicators that may not be identified by rules inspecting only other URI representations.

The alert confirms that the configured pattern matched the request. It does not independently confirm successful JavaScript execution or exploitation.

## 4. HTTP Traffic Analysis

The following HTTP metadata was recorded by Suricata.

| Field | Observed Value |
|---|---|
| HTTP Method | GET |
| HTTP Hostname | `localhost` |
| HTTP Port | `8080` |
| User-Agent | Chrome 158 on macOS |
| HTTP Protocol | HTTP/1.1 |
| HTTP Status Code | `200` |
| Content Type | `text/html` |
| HTTP Referer | `http://localhost:8080/vulnerabilities/xss_r/` |
| Response Length | `1075` bytes |

**Observed HTTP Request:**

```http
GET /vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E
```

**Decoded parameter:**

```html
<script>alert(1)</script>
```

**Request analysis:**

The request contained the following URL-encoded characters:

| Encoded Value | Decoded Character |
|---|---|
| `%3C` | `<` |
| `%3E` | `>` |
| `%28` | `(` |
| `%29` | `)` |
| `%2F` | `/` |

The `name` parameter contained a JavaScript script tag with an `alert(1)` function.

The request targeted DVWA's reflected XSS endpoint:

`/vulnerabilities/xss_r/`

**User-Agent analysis:**

The recorded User-Agent identified Chrome 158 running on macOS.

This provides information about the client software reported in the HTTP request. It does not independently establish the identity of the person generating the request.

**Server response analysis:**

The server returned HTTP status `200`, indicating a successful HTTP response.

The response length was recorded as `1075` bytes.

However, the response code alone does not establish whether the supplied JavaScript was reflected into the page or executed by the browser.

## 5. Investigation Findings

Based on the available Suricata EVE JSON evidence, the following observations were established:

1. Suricata generated an alert for signature `1000104`.
2. The source IP was `172.21.0.1`.
3. The destination IP was `172.21.0.2`.
4. The destination port was `80`.
5. The HTTP request used the GET method.
6. The requested endpoint was `/vulnerabilities/xss_r/`.
7. The `name` parameter contained a URL-encoded JavaScript script tag.
8. The User-Agent identified Chrome 158 on macOS.
9. Suricata recorded the action as `allowed`.
10. The HTTP server returned status `200`.
11. The event recorded rule revision `2` and severity `2`.
12. The event shared the same timestamp, flow ID and HTTP request details as the alert generated by SID `1000103`.

**Overlapping detection observation:**

The same HTTP request triggered both:

- SID `1000103` — Possible XSS script injection.
- SID `1000104` — Possible URL-encoded XSS.

This demonstrates that two custom signatures identified different indicators within the same request.

These alerts should be correlated as one observed HTTP request rather than treated as two independent attack attempts.

**Evidence source:**

`logs/suricata/eve.json`

**Validation command:**

```bash
grep '"signature_id":1000104' logs/suricata/eve.json | tail -1
```

This command retrieves the most recent EVE JSON event matching the custom detection signature.

## 6. Impact Assessment

**Potential Security Risk:** URL-encoded XSS indicator detected; successful exploitation not confirmed.

URL-encoded XSS indicators can be associated with attempts to inject JavaScript into web applications.

If successfully exploited, XSS vulnerabilities can potentially allow malicious JavaScript to execute in a victim's browser within the security context of the affected application.

Potential consequences include:

- Unauthorised actions through a victim's browser.
- Exposure of information accessible to the application.
- Manipulation of displayed web content.
- Session-related security risks, depending on application protections.

However, the available evidence does not confirm:

- Successful JavaScript execution.
- Successful XSS exploitation.
- Session cookie theft.
- Unauthorised access to user accounts.
- Compromise of the web application.
- Exposure of sensitive information.

The HTTP `200` response does not independently establish successful exploitation.

## 7. Recommended Analyst Actions

If this alert occurred in a production environment, the following actions would be appropriate:

1. **Validate the source:** Identify the system or user associated with source IP `172.21.0.1`.
2. **Correlate alerts:** Examine SID `1000103` and SID `1000104` together because they relate to the same HTTP request.
3. **Review related activity:** Search for additional encoded XSS indicators originating from the same source.
4. **Inspect application logs:** Examine application logs for unusual input submitted to the affected endpoint.
5. **Review browser-side behaviour:** Determine whether the supplied JavaScript was reflected and executed.
6. **Inspect input handling:** Verify that user-controlled input is properly encoded and sanitised before being displayed.
7. **Review Content Security Policy:** Check whether appropriate CSP restrictions are configured.
8. **Escalate if necessary:** Refer confirmed exploitation to the application security or incident response team.

These are recommended investigation actions and have not been recorded as completed actions in this lab.

## 8. Final Analyst Conclusion

Suricata successfully detected a URL-encoded JavaScript script-injection indicator using custom signature `1000104`.

The request originated from `172.21.0.1` and targeted the DVWA application at `172.21.0.2` on port `80`.

The event was recorded with Medium priority (2), rule revision `2`, and action `allowed`.

The HTTP server returned status `200`. The request contained the URL-encoded payload:

`<script>alert(1)</script>`

The same HTTP request also triggered SID `1000103`, demonstrating overlapping detection coverage between the standard XSS indicator rule and the URL-encoded XSS rule.

The available evidence confirms that both detection signatures matched the request. However, it does not establish whether the injected JavaScript was successfully executed in a browser.

**Final Assessment:** URL-encoded XSS indicator detected. Successful exploitation not confirmed.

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
**Report:** SOC Investigation Report 04  
**Detection Engine:** Suricata IDS  
**Author:** SOC Lab Analyst