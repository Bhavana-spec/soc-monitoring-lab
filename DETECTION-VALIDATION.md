# Suricata Detection Validation Report

## 1. Project Overview

**Project:** Enterprise SOC Monitoring & Detection Lab  
**Detection Engine:** Suricata 8.x  
**Log Format:** EVE JSON  
**Log Location:** `logs/suricata/eve.json`  
**Test Environment:** Docker-based DVWA web application  
**Total Custom Rules:** 11  
**Validation Status:** 11/11 rules triggered during controlled tests

### Objective

The objective of this validation exercise was to develop and test custom Suricata detection rules for suspicious HTTP requests and common web application attack indicators.

The tests were conducted in an isolated lab environment using DVWA as the target application.

The generated alerts were recorded in Suricata's EVE JSON log for subsequent analysis and ingestion into the Elasticsearch and Kibana monitoring stack.

## 2. Lab Architecture

The environment consists of:

- **DVWA:** Intentionally vulnerable web application used as the test target.
- **Suricata:** Network intrusion detection engine monitoring HTTP traffic.
- **Filebeat:** Collects and forwards Suricata EVE JSON events.
- **Elasticsearch:** Stores and indexes security events.
- **Kibana:** Provides security dashboards and event investigation.

### Event Flow

```text
Test Client
    |
    | HTTP Requests
    v
DVWA Web Application
    |
    | Network Traffic
    v
Suricata IDS
    |
    | EVE JSON Alerts
    v
Filebeat
    |
    v
Elasticsearch
    |
    v
Kibana Dashboard
```

## 3. Custom Detection Rules

The following 11 custom signatures were developed and tested.

| SID | Detection Rule | Category | Severity | Revision |
|---|---|---|---|---|
| 1000101 | Possible UNION-based SQL injection | SQL Injection | 1 - High | 2 |
| 1000102 | Possible time-based SQL injection | SQL Injection | 1 - High | 2 |
| 1000103 | Possible XSS script injection | Cross-Site Scripting | 2 - Medium | 2 |
| 1000104 | Possible URL-encoded XSS | Cross-Site Scripting | 2 - Medium | 2 |
| 1000105 | Possible directory traversal | Directory Traversal | 3 - Low | 1 |
| 1000106 | Possible encoded directory traversal | Directory Traversal | 2 - Medium | 2 |
| 1000107 | Possible command injection indicator | Command Injection | 3 - Low | 2 |
| 1000108 | SQLMap scanner user agent detected | Web Reconnaissance | 3 - Low | 1 |
| 1000109 | Sensitive .env file access attempt | Web Reconnaissance | 3 - Low | 1 |
| 1000110 | Git configuration access attempt | Web Reconnaissance | 3 - Low | 1 |
| 1000111 | Suspicious HTTP TRACE method | HTTP Methods | 3 - Low | 1 |

## 4. Validation Results

All 11 custom signatures generated corresponding Suricata EVE alerts during controlled testing.

| SID | Test Scenario | Result |
|---|---|---|
| 1000101 | UNION-based SQL injection indicator | Triggered |
| 1000102 | Time-based SQL injection indicator | Triggered |
| 1000103 | XSS script injection | Triggered |
| 1000104 | URL-encoded XSS indicator | Triggered |
| 1000105 | Directory traversal indicator | Triggered |
| 1000106 | URL-encoded directory traversal | Triggered |
| 1000107 | Command injection indicator (`whoami`) | Triggered |
| 1000108 | SQLMap User-Agent identification | Triggered |
| 1000109 | `.env` file access attempt | Triggered |
| 1000110 | `/.git/config` access attempt | Triggered |
| 1000111 | HTTP TRACE method request | Triggered |

**Validation result: 11/11 custom rules triggered.**

The alerts were verified using the Suricata EVE JSON log.

Example validation command:

```bash
grep '"signature_id":1000101' logs/suricata/eve.json | tail -1
```

To validate another signature, replace `1000101` with its corresponding SID.

## 5. Selected Alert Evidence

### 5.1 UNION-Based SQL Injection

**Signature ID:** 1000101  
**Signature:** SOC LAB - Possible UNION-based SQL injection  
**Severity:** 1 - High  
**Revision:** 2

Observed HTTP request:

```http
GET /vulnerabilities/sqli/?id=1+UNION+SELECT+1%2c2&Submit=Submit
```

Observed event details:

- Source IP: `172.21.0.1`
- Destination IP recorded in the event: `172.21.0.3`
- Destination port: `80`
- HTTP method: `GET`
- HTTP response: `302`
- Suricata action: `allowed`
- User-Agent: `curl/8.7.1`

**Analysis:** The request contained UNION and SELECT indicators in the HTTP URI, matching the custom detection signature.

The HTTP response was a redirect to `../../login.php`.

The alert confirms that the detection pattern matched. It does not establish successful SQL injection or database compromise.

### 5.2 Cross-Site Scripting

**Signature ID:** 1000103  
**Severity:** 2 - Medium  
**Revision:** 2

Observed request:

```text
/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E
```

Observed HTTP response: `200`

**Analysis:** Suricata detected the script-injection indicator in the HTTP URI. The response code alone does not establish whether the script executed in a browser.

### 5.3 Encoded Directory Traversal

**Signature ID:** 1000106  
**Severity:** 2 - Medium  
**Revision:** 2

Observed request:

```text
/?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd
```

Observed HTTP response: `302`

**Analysis:** The rule detected URL-encoded directory traversal indicators in the raw HTTP URI.

The alert establishes detection of the request pattern, not successful access to the requested file.

### 5.4 Command Injection Indicator

**Signature ID:** 1000107  
**Severity:** 3 - Low  
**Revision:** 2

Observed request:

```text
/?cmd=whoami
```

Observed HTTP response: `302`

**Analysis:** The rule detected the `whoami` indicator in the HTTP URI. This does not prove that an operating-system command was executed.

### 5.5 SQLMap Scanner Identification

**Signature ID:** 1000108  
**Severity:** 3 - Low  
**Revision:** 1

Observed User-Agent:

```text
sqlmap/1.8
```

**Analysis:** Suricata identified a User-Agent string associated with SQLMap. User-Agent strings can be changed or spoofed, so this is an indicator rather than definitive proof of scanner identity.

### 5.6 Sensitive Configuration File Access

**Signature ID:** 1000109  
**Severity:** 3 - Low  
**Revision:** 1

Observed request:

```text
GET /.env
```

Observed HTTP response: `404`

**Analysis:** The rule detected an attempt to access a potentially sensitive environment configuration file. The response indicates that the requested resource was not found; no disclosure was established.

### 5.7 Git Configuration Access

**Signature ID:** 1000110  
**Severity:** 3 - Low  
**Revision:** 1

Observed request:

```text
GET /.git/config
```

Observed HTTP response: `404`

**Analysis:** The rule detected an attempt to access Git repository configuration. The response indicates that the requested resource was not found.

### 5.8 HTTP TRACE Method

**Signature ID:** 1000111  
**Severity:** 3 - Low  
**Revision:** 1

Observed HTTP method:

```http
TRACE
```

Observed HTTP response: `405`

**Analysis:** Suricata detected the TRACE method. The HTTP response indicates that the server rejected the method.

## 6. Severity Classification

The custom rules use Suricata's configured priority values:

| Severity | Priority | Interpretation |
|---|---|---|
| High | 1 | Higher-priority detection |
| Medium | 2 | Moderate-priority detection |
| Low | 3 | Lower-priority detection |

These values represent the priorities configured in the custom signatures. They are not independently measured assessments of business impact or successful exploitation.

## 7. Validation Methodology

The validation process followed these steps:

1. Created custom Suricata signatures for suspicious HTTP request patterns.
2. Validated the rule configuration using Suricata's configuration test.
3. Restarted Suricata to load the updated rules.
4. Generated controlled HTTP requests against DVWA.
5. Inspected `logs/suricata/eve.json` for matching signature IDs.
6. Checked the recorded HTTP request and response metadata.
7. Confirmed that each of the 11 signatures generated an alert.

## 8. Limitations

- Testing was conducted in an isolated lab environment.
- Validation confirms that the configured signatures matched the tested request patterns.
- Successful exploitation, data access, or system compromise was not established.
- HTTP status codes provide response context but do not independently prove whether an attack succeeded.
- The rules have not been evaluated against a large production traffic dataset.
- False-positive and false-negative rates have not been measured.
- The tests do not establish the effectiveness of these rules against every variation or encoding of the tested attack patterns.

## 9. Conclusion

The Enterprise SOC Monitoring & Detection Lab successfully demonstrated the development and validation of 11 custom Suricata detection signatures across six detection categories.

The signatures generated EVE JSON alerts during controlled tests, providing structured security telemetry for ingestion into Elasticsearch and visualisation in Kibana.

This exercise demonstrates practical experience with:

- Network intrusion detection.
- Custom Suricata rule development.
- HTTP traffic inspection.
- Detection validation.
- EVE JSON log analysis.
- Filebeat log ingestion.
- Elasticsearch event storage.
- Kibana security monitoring.

**Next development stage:** Create SOC investigation reports that document alert triage, supporting evidence, analyst reasoning, and conclusions.