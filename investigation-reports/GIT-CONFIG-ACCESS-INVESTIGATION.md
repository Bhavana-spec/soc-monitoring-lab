# SOC Investigation Report 10: Git Configuration Access Attempt

## 1. Incident Overview

| Field | Details |
|---|---|
| Incident Name | Git Configuration Access Attempt |
| Detection Source | Suricata IDS |
| Detection Rule | SOC LAB - Git configuration access attempt |
| Signature ID | 1000110 |
| Rule Revision | 1 |
| Severity | 3 – Low |
| Event Type | Alert |
| Detection Status | Successfully detected |
| HTTP Method | GET |
| Requested Resource | `/.git/config` |
| HTTP Response | 404 – Not Found |
| Suricata Action | Allowed |
| Timestamp | 2026-11-25 16:43:47.940789 UTC |

## 2. Alert Evidence

Suricata generated an alert when an HTTP GET request attempted to access the Git configuration endpoint.

**Observed network details:**

| Field | Value |
|---|---|
| Source IP | 172.21.0.1 |
| Source Port | 60992 |
| Destination IP | 172.21.0.2 |
| Destination Port | 80 |
| Protocol | TCP |
| Application Protocol | HTTP |
| HTTP Hostname | localhost |
| User-Agent | curl/8.7.1 |
| Requested URI | `/.git/config` |
| HTTP Status Code | 404 |
| Response Length | 286 bytes |
| Suricata Action | allowed |
| Flow ID | 861901378901811 |

## 3. Detection Analysis

The request targeted `/.git/config`, a file normally associated with a Git repository's configuration metadata.

If a web server unintentionally exposes its `.git` directory, an external requester may be able to retrieve repository metadata and potentially obtain information about the application's source code or repository structure.

The custom Suricata rule detected the request by matching the `/.git/config` URI.

The observed HTTP response was **404 Not Found**. This indicates that the requested resource was not available at the requested endpoint. The available evidence does not establish that Git configuration data or source code was successfully retrieved.

## 4. Investigation Findings

The investigation established the following:

- A request was made to the sensitive-looking `/.git/config` endpoint.
- The request originated from `172.21.0.1` and targeted the web application at `172.21.0.2`.
- The request used the `curl/8.7.1` User-Agent.
- Suricata successfully generated an alert with signature ID `1000110`.
- The server returned HTTP 404.
- The available event does not demonstrate successful access to Git configuration data.

## 5. Security Impact Assessment

**Potential risk:** Exposure of Git repository metadata.

If the `.git` directory were publicly accessible, an attacker could potentially retrieve repository information and use it to investigate the application's implementation.

**Observed impact:** No successful file retrieval was demonstrated by the available evidence.

The HTTP 404 response suggests that the requested resource was not found at the tested endpoint. However, this single response does not establish whether other repository metadata or sensitive files are exposed elsewhere.

## 6. Recommended Remediation

1. Ensure that `.git` directories are excluded from production web deployments.
2. Configure the web server to deny access to hidden repository directories and files.
3. Review deployment procedures to prevent source-control metadata from being published.
4. Perform authorised checks for accidental exposure of repository files.
5. Monitor repeated requests for `.git`, `.svn`, and other sensitive configuration paths.
6. Review web server access logs for additional requests targeting repository metadata.

## 7. Conclusion

The Enterprise SOC Monitoring Lab successfully detected an HTTP request targeting the Git configuration endpoint using custom Suricata rule SID `1000110`.

The web server returned HTTP 404, and the available evidence does not demonstrate successful access to the requested file.

**Final Assessment:** Detection validated. Potential repository metadata discovery attempt identified. Successful data exposure not established.

**Evidence Source:** Suricata EVE JSON logs (`logs/suricata/eve.json`).