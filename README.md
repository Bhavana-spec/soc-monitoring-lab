# Enterprise SOC Monitoring & Detection Lab

A containerised Security Operations Centre (SOC) monitoring and detection environment built using Docker, Suricata, Elasticsearch, Filebeat, Kibana and DVWA.

This project demonstrates network-based intrusion detection, centralised security log collection, security event analysis, custom detection engineering and incident investigation.

## Project Overview

The objective of this lab is to simulate a small-scale SOC environment in which suspicious web traffic is monitored, analysed and documented.

Suricata monitors network traffic and generates security alerts based on custom detection rules. Filebeat collects Suricata EVE JSON events and forwards them to Elasticsearch. Kibana provides a centralised interface for analysing security events and visualising alert activity.

DVWA (Damn Vulnerable Web Application) provides a controlled environment for generating test traffic and validating detection rules.

## Architecture

              Security Testing
                     |
                     v
          +----------------------+
          |         DVWA         |
          |  Vulnerable Web App  |
          +----------------------+
                     |
                     v
          +----------------------+
          |       Suricata       |
          |   Network IDS        |
          | Custom Detection     |
          |       Rules          |
          +----------------------+
                     |
                     v
          +----------------------+
          |    EVE JSON Logs     |
          +----------------------+
                     |
                     v
          +----------------------+
          |       Filebeat       |
          |   Log Collection     |
          +----------------------+
                     |
                     v
          +----------------------+
          |    Elasticsearch     |
          |   Event Storage      |
          +----------------------+
                     |
                     v
          +----------------------+
          |        Kibana        |
          | Dashboards & Analysis|
          +----------------------+


## Technology Stack

| Technology | Purpose |
|---|---|
| Docker | Containerisation and service deployment |
| Docker Compose | Multi-container orchestration |
| DVWA | Controlled vulnerable web application |
| Suricata 8.0.8 | Network intrusion detection |
| Filebeat 8.17.0 | Security log collection and forwarding |
| Elasticsearch 8.17.0 | Security event storage and indexing |
| Kibana 8.17.0 | Event analysis and visualisation |
| YAML | Service and Filebeat configuration |
| JSON | Suricata EVE event format |

## Detection Engineering

Eleven custom Suricata detection rules were developed and tested against controlled HTTP requests.

| Category | Detection | SID |
|---|---|---:|
| SQL Injection | UNION-based SQL injection indicator | 1000101 |
| SQL Injection | Time-based SQL injection indicator | 1000102 |
| Cross-Site Scripting | Script injection indicator | 1000103 |
| Cross-Site Scripting | URL-encoded XSS indicator | 1000104 |
| Directory Traversal | Directory traversal indicator | 1000105 |
| Directory Traversal | Encoded directory traversal indicator | 1000106 |
| Command Injection | `whoami` command indicator | 1000107 |
| Web Reconnaissance | SQLMap User-Agent detection | 1000108 |
| Sensitive File Access | `.env` access attempt | 1000109 |
| Sensitive File Access | Git configuration access attempt | 1000110 |
| HTTP Methods | Suspicious HTTP TRACE method | 1000111 |

These rules identify suspicious request patterns. An alert indicates a matching pattern, not necessarily a successful exploit or compromise.

## Security Monitoring Dashboard

The Kibana dashboard, named **Enterprise SOC Monitoring Dashboard**, provides visibility into security alert activity.

Dashboard visualisations include:

- Total Security Alerts
- High-Severity Alerts
- Medium-Severity Alerts
- Low-Severity Alerts
- Alert Severity Distribution
- Alerts Over Time
- Recent Security Alerts

The dashboard uses Suricata events ingested through Filebeat and indexed in Elasticsearch.

## Incident Investigation

Individual investigation reports document the evidence and analysis associated with the custom detection rules.

The reports cover:

1. UNION-based SQL Injection
2. Time-based SQL Injection
3. Cross-Site Scripting
4. URL-encoded XSS
5. Directory Traversal
6. Encoded Directory Traversal
7. Command Injection Indicator
8. SQLMap Scanner Detection
9. Sensitive `.env` File Access
10. Git Configuration Access
11. Suspicious HTTP TRACE Method

Each investigation considers available network evidence, alert metadata, HTTP request details, server response and recommended remediation.

See the [`investigation-reports/`](investigation-reports/) directory for the individual reports.

See [`DETECTION-VALIDATION.md`](DETECTION-VALIDATION.md) for the detection validation documentation.

## Project Structure

soc-monitoring-lab/
│
├── docker-compose.yml
├── README.md
├── .gitignore
├── DETECTION-VALIDATION.md
│
├── elasticsearch/
│
├── filebeat/
│   └── filebeat.yml
│
├── investigation-reports/
│   ├── SQL-INJECTION-INVESTIGATION.md
│   ├── TIME-BASED-SQL-INJECTION-INVESTIGATION.md
│   ├── XSS-INVESTIGATION.md
│   ├── URL-ENCODED-XSS-INVESTIGATION.md
│   ├── DIRECTORY-TRAVERSAL-INVESTIGATION.md
│   ├── ENCODED-DIRECTORY-TRAVERSAL-INVESTIGATION.md
│   ├── COMMAND-INJECTION-INVESTIGATION.md
│   ├── SQLMAP-SCANNER-INVESTIGATION.md
│   ├── ENV-FILE-ACCESS-INVESTIGATION.md
│   ├── GIT-CONFIG-ACCESS-INVESTIGATION.md
│   └── HTTP-TRACE-METHOD-INVESTIGATION.md
│
├── kibana/
│
├── logs/
│
└── suricata/
    └── rules/
        └── suricata.rules


## Deployment

### Prerequisites

- Docker Desktop
- Docker Compose
- Git
- macOS, Linux or another supported Docker environment

### 1. Clone the repository
git clone [https://github.com/Bhavana-spec/soc-monitoring-lab.git](https://github.com/Bhavana-spec/soc-monitoring-lab.git)
cd soc-monitoring-lab


### 2. Start the environment
docker compose up -d


### 3. Check running containers

docker compose ps


### 4. Validate Suricata configuration
docker exec suricata suricata -
T -c /etc/suricata/suricata.yaml


### 5. Access the services

| Service | Local URL |
|---|---|
| DVWA | http://localhost:8080 |
| Elasticsearch | http://localhost:9200 |
| Kibana | http://localhost:5601 |

### 6. Monitor Suricata alerts

tail -f logs/suricata/eve.json

### 7. View container logs
docker compose logs -f suricata

## Skills Demonstrated

- Security monitoring and event analysis
- Network intrusion detection
- Custom Suricata rule development
- HTTP traffic inspection
- SQL injection and XSS detection patterns
- Directory traversal and command injection indicators
- Security log collection and centralisation
- Elasticsearch event indexing
- Kibana dashboard development
- Docker and Docker Compose
- Incident investigation and technical documentation
- Detection validation and troubleshooting

## Security and Testing Disclaimer

This project is intended for educational and defensive security purposes.

All security testing is performed within a controlled local lab environment using DVWA.

The detection rules are designed to identify suspicious traffic patterns. They do not independently establish successful exploitation, compromise or data disclosure.

The Elasticsearch security configuration in this lab is intended only for an isolated local environment. It should not be exposed to untrusted networks or used as a production security configuration.
## DVWA Testing Environment

DVWA (Damn Vulnerable Web Application) was used as a controlled environment to generate vulnerable web traffic and validate the custom Suricata detection rules.

### 1. DVWA Homepage
![DVWA Homepage](screenshots/08-dvwa-homepage.png)

### 2. SQL Injection Testing
![DVWA SQL Injection Module](screenshots/09-dvwa-sqli-module.png)

### 3. Reflected XSS Testing
![DVWA XSS Module](screenshots/10-dvwa-xss-module.png)

## Kibana Screenshots

The following screenshots demonstrate the SOC monitoring dashboard, alert visualisations and individual security events detected by Suricata and analysed in Kibana.

### 1. Enterprise SOC Monitoring Dashboard
![Enterprise SOC Monitoring Dashboard](screenshots/01-enterprise-soc-dashboard.png)

### 2. Alert Severity Distribution
![Alert Severity Distribution](screenshots/02-alert-severity-distribution.png)

### 3. Alerts Over Time
![Alerts Over Time](screenshots/03-alerts-over-time.png)

### 4. Recent Security Alerts
![Recent Security Alerts](screenshots/04-recent-security-alerts.png)

### 5. Suricata Detection Events in Discover
![Detection Events in Discover](screenshots/05-detection-events-discover.png)

### 6. Individual XSS Alert Details
![XSS Alert Event Details](screenshots/06-xss-alert-event-details.png)

### 7. XSS Alert JSON Evidence
![XSS Alert JSON Event](screenshots/07-xss-alert-json-event.png)

## Kibana Dashboard Import

The repository includes an exported Kibana dashboard and its related saved objects.

### Importing the Dashboard

1. Clone the repository.
2. Start the Docker environment using `docker compose up -d`.
3. Open Kibana at http://localhost:5601.
4. Navigate to Stack Management → Saved Objects.
5. Click Import.
6. Select `kibana/enterprise-soc-dashboard.ndjson`.
7. Complete the import.

The imported dashboard uses the `filebeat-*` data view. Ensure that Suricata events have been ingested into Elasticsearch before analysing the dashboard.


## Future Improvements

- Improve detection precision and reduce false positives.
- Add additional protocol and network-layer detection rules.
- Develop alert correlation and investigation workflows.
- Integrate additional security data sources.
- Improve dashboard visualisations and incident severity analysis.
- Add automated detection regression testing.

---

**Project:** Enterprise SOC Monitoring & Detection Lab  
**Focus:** Security Operations | Network Detection | SIEM | Detection Engineering