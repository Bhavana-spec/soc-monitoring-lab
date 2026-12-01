# SOC Investigation Report 11: Suspicious HTTP TRACE Method

## 1. Incident Overview

| Field | Details |
|---|---|
| Incident Name | Suspicious HTTP TRACE Method |
| Detection Source | Suricata IDS |
| Detection Rule | SOC LAB - Suspicious HTTP TRACE method |
| Signature ID | 1000111 |
| Rule Revision | 1 |
| Severity | 3 – Low |
| Event Type | Alert |
| Detection Status | Successfully detected |
| HTTP Method | TRACE |
| Requested Resource | `/` |
| HTTP Response | 405 – Method Not Allowed |
| Suricata Action | Allowed |
| Timestamp | 2026-11-25 16:44:15.949377 UTC |

## 2. Alert Evidence

Suricata generated an alert after detecting an HTTP TRACE request sent to the web application.

**Observed network details:**

| Field | Value |
|---|---|
| Source IP | 172.21.0.1 |
| Source Port | 63278 |
| Destination IP | 172.21.0.2 |
| Destination Port | 80 |
| Protocol | TCP |
| Application Protocol | HTTP |
| HTTP Hostname | localhost |
| User-Agent | curl/8.7.1 |
| HTTP Method | TRACE |
| Requested URI | `/` |
| HTTP Version | HTTP/1.1 |
| HTTP Status Code | 405 |
| Response Length | 300 bytes |
| Suricata Action | allowed |
| Flow ID | 2129536162787766 |

## 3. Detection Analysis

The HTTP TRACE method is intended for diagnostic purposes. It allows a client to request that a server reflect the received request back in its response.

If enabled and improperly configured, TRACE may introduce security concerns, including potential cross-site tracing risks in certain environments.

The custom Suricata rule detected the HTTP method by inspecting the HTTP request method field and matching the value `TRACE`.

The server returned **405 Method Not Allowed**, indicating that the requested method was not permitted for this resource.

## 4. Investigation Findings

The investigation established the following:

- An HTTP TRACE request was sent to the web application.
- The request originated from `172.21.0.1` and targeted `172.21.0.2`.
- The request used the `curl/8.7.1` User-Agent.
- Suricata successfully generated an alert with signature ID `1000111`.
- The web server returned HTTP 405.
- The available evidence does not indicate that the TRACE operation was successfully performed.

## 5. Security Impact Assessment

**Potential risk:** Use of an HTTP method that may expose request information under certain configurations.

**Observed impact:** The server rejected the TRACE request with HTTP 405 Method Not Allowed.

There is no evidence in this event that request contents were reflected or that sensitive information was disclosed.

## 6. Recommended Remediation

1. Keep the HTTP TRACE method disabled unless there is a documented operational requirement.
2. Review web server configuration to ensure unnecessary HTTP methods are restricted.
3. Monitor HTTP requests using TRACE and other unexpected methods.
4. Review web server access logs for repeated attempts to use restricted methods.
5. Periodically validate allowed HTTP methods as part of web application security testing.

## 7. Conclusion

The Enterprise SOC Monitoring Lab successfully detected an HTTP TRACE request using custom Suricata rule SID `1000111`.

The web server responded with HTTP 405 Method Not Allowed, demonstrating that the method was rejected in this test.

**Final Assessment:** Detection validated. Suspicious HTTP method identified. Server rejected the request; successful TRACE execution was not demonstrated.

**Evidence Source:** Suricata EVE JSON logs (`logs/suricata/eve.json`).
