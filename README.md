# QuishGate

**Professional QR security console** for detecting malicious QR codes, phishing links, payment tampering, and scam SMS messages.

QuishGate analyses QR payloads with pure string and structure checks. It never opens, fetches, or pays anything. It ships with a Live Cyber Threat Monitor, an Analytics dashboard, a QR Diff detector, and a Contact page.

![Dashboard](docs/dashboard.png)

---

## Table of contents

1. [Features](#features)
2. [How it works](#how-it-works)
3. [Architecture](#architecture)
4. [Scan pipeline](#scan-pipeline)
5. [Payment Shield flow](#payment-shield-flow)
6. [Bank SMS check flow](#bank-sms-check-flow)
7. [Threat Monitor data flow](#threat-monitor-data-flow)
8. [Contact form flow](#contact-form-flow)
9. [Dashboard pages](#dashboard-pages)
10. [API reference](#api-reference)
11. [Quick start](#quick-start)
12. [Configuration](#configuration)
13. [Enabling contact form email](#enabling-contact-form-email)
14. [Testing](#testing)
15. [Safety and ethical use](#safety-and-ethical-use)
16. [Developer](#developer)

---

## Features

| | Feature | What it does |
|:-:|---|---|
| 🔍 | **QR Analyzer** | Paste a payload or scan a QR with the camera. Returns a risk score, level, and findings. |
| 💳 | **Payment Shield** | Compares a UPI QR against a trusted reference to catch payment tampering. |
| 🔀 | **QR Diff** | Upload or scan two QR images and compare their payloads side by side. |
| 📱 | **Bank SMS Check** | Verifies a debit SMS after payment to flag scam indicators. |
| 🌐 | **Threat Monitor** | Live global threat intelligence from PhishStats and OpenPhish, with optional AlienVault OTX. |
| 📊 | **Analytics** | Risk distribution and daily scan charts built from real local data. |
| 🗂️ | **Scan History** | Searchable event log with PDF export. |
| 🎓 | **Learning Center** | Ten annotated QR payload examples. |
| ✉️ | **Contact** | Developer profile and a contact form with optional SMTP delivery. |

---

## How it works

```mermaid
flowchart LR
    A["Scan or paste QR"] --> B["QuishGate analysis"]
    B --> C{"Risk level"}
    C -->|Low| D["Safe to review"]
    C -->|Medium| E["Verify before acting"]
    C -->|High| F["Do not open or pay"]
    B --> G[("Event stored in SQLite")]
    G --> H["Dashboard, Analytics, History"]
```

---

## Architecture

The browser only talks to the QuishGate server. The server is the only component that reaches external threat feeds, which keeps the browser free of third-party requests.

```mermaid
flowchart LR
    subgraph Browser["Browser"]
        UI["Dashboard UI"]
    end

    subgraph Server["Flask app · 127.0.0.1:8080"]
        API["REST API /api/*"]
        ENGINE["Analysis engine<br/>string and structure checks"]
        CACHE["Threat intel cache<br/>5 min TTL"]
        DB[("SQLite<br/>QUISHGATE_DB")]
        MAIL["SMTP sender"]
    end

    subgraph External["External services"]
        PS["PhishStats"]
        OP["OpenPhish"]
        OTX["AlienVault OTX<br/>optional key"]
        SMTP["SMTP server"]
    end

    UI -->|"JSON over HTTP"| API
    API --> ENGINE
    API --> DB
    API --> CACHE
    API --> MAIL
    CACHE -.->|"server-side fetch"| PS
    CACHE -.->|"server-side fetch"| OP
    CACHE -.->|"if key set"| OTX
    MAIL --> SMTP
```

---

## Scan pipeline

What happens when a payload hits `POST /api/analyze`.

```mermaid
flowchart TD
    START(["POST /api/analyze"]) --> PARSE["Parse payload"]
    PARSE --> TYPE{"Payload type?"}

    TYPE -->|"URL"| URL["Check scheme, host,<br/>encoding and redirects"]
    TYPE -->|"UPI"| UPI["Extract payee and amount fields"]
    TYPE -->|"Plain text or other"| TXT["Check for embedded links<br/>and pressure wording"]

    URL --> FIND["Collect findings"]
    UPI --> FIND
    TXT --> FIND

    FIND --> SCORE["Compute risk score"]
    SCORE --> LEVEL{"Score band"}
    LEVEL -->|"Low"| R1["Level: low"]
    LEVEL -->|"Medium"| R2["Level: medium"]
    LEVEL -->|"High"| R3["Level: high"]

    R1 --> SAVE[("Store event")]
    R2 --> SAVE
    R3 --> SAVE
    SAVE --> RESP(["Return score, level, findings"])
```

> The diagram shows the general flow. Check the analysis module for the exact checks and score bands.

---

## Payment Shield flow

Compares a UPI QR the user scanned against a trusted reference they supply.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant UI as Payment Shield page
    participant API as POST /api/upi/compare
    participant Parser as UPI parser

    User->>UI: Scan UPI QR and enter trusted reference
    UI->>API: Scanned payload and expected values
    API->>Parser: Parse both payloads
    Parser-->>API: Parsed fields
    API->>API: Compare each field
    alt All fields match
        API-->>UI: Verdict: match
        UI-->>User: Safe to pay
    else One or more fields differ
        API-->>UI: Verdict: tamper with list of mismatches
        UI-->>User: Do not pay and show differences
    end
```

---

## Bank SMS check flow

Verifies a debit SMS after a payment, to catch scam messages that imitate bank alerts.

```mermaid
flowchart LR
    IN["Paste bank debit SMS"] --> API["POST /api/sms/check"]
    API --> IND["Scan for scam indicators"]
    IND --> Q{"Indicators found?"}
    Q -->|"No"| OK["Verdict: looks consistent"]
    Q -->|"Yes"| BAD["Verdict: possible scam"]
    OK --> LOG[("Log event")]
    BAD --> LOG
    LOG --> OUT["Show verdict and findings"]
```

---

## Threat Monitor data flow

The feed is cached for 5 minutes so repeated page loads do not hammer upstream services.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant UI as Threat Monitor
    participant API as GET /api/threat-intel
    participant Cache as Cache
    participant Feeds as PhishStats, OpenPhish, OTX

    User->>UI: Open Threat Monitor
    UI->>API: Request threat intel
    API->>Cache: Look up entry
    alt Cache fresh (under 5 min)
        Cache-->>API: Cached data
    else Cache stale or empty
        API->>Feeds: Fetch feeds server-side
        Feeds-->>API: Raw indicators
        API->>Cache: Store merged result
    end
    API-->>UI: Threat indicators
    UI-->>User: Live table and map
```

---

## Contact form flow

The form always validates and logs a submission. Email is sent only when SMTP is configured, and the server never claims delivery it did not make.

```mermaid
flowchart TD
    SUB(["Visitor submits form"]) --> VAL{"Input valid?"}
    VAL -->|"No"| ERR["Return validation errors"]
    VAL -->|"Yes"| LOG[("Log submission")]
    LOG --> SMTP{"SMTP configured?"}
    SMTP -->|"Yes"| SEND["Send email via STARTTLS"]
    SEND --> OKS(["Success: message delivered"])
    SMTP -->|"No"| NOTE(["Received, but email not configured.<br/>Reach out directly at the developer email."])
```

---

## Dashboard pages

```mermaid
flowchart LR
    subgraph MAIN["Main"]
        D["Dashboard"]
        QA["QR Analyzer"]
        PS["Payment Shield"]
        QD["QR Diff"]
        BS["Bank SMS"]
    end

    subgraph INTEL["Intelligence"]
        TM["Threat Monitor"]
        AN["Analytics"]
        SH["Scan History"]
    end

    subgraph LEARN["Learn"]
        LC["Learning Center"]
    end

    subgraph ABOUT["About"]
        CT["Contact"]
    end

    D --> QA
    D --> PS
    D --> QD
    D --> BS
    D --> TM
    D --> AN
    D --> SH
    D --> LC
    D --> CT
```

| Page | Description |
|---|---|
| Dashboard | Live stats, education cards, and how-it-works steps |
| QR Analyzer | Paste or camera-scan any QR code for a risk score |
| Payment Shield | Compare a UPI QR against a trusted reference |
| QR Diff | Upload or scan two QR images to compare payloads |
| Bank SMS | Verify a bank debit SMS after a payment |
| Threat Monitor | Live global threat intelligence (PhishStats, OpenPhish, optional OTX) |
| Analytics | Risk distribution and daily scan charts from real local data |
| Scan History | Searchable event log with PDF export |
| Learning Center | Ten annotated QR payload examples |
| Contact | Developer profile, social links, and contact form |

---

## API reference

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Liveness check |
| `POST` | `/api/analyze` | Analyse a QR payload and return risk score, level, and findings |
| `POST` | `/api/upi/compare` | Compare a UPI payload against expected values |
| `POST` | `/api/sms/check` | Check a bank debit SMS for scam indicators |
| `GET` | `/api/history` | Recent scan events (searchable) |
| `DELETE` | `/api/history` | Clear all stored events |
| `GET` | `/api/logs` | Paginated event log with optional kind and query filter |
| `GET` | `/api/stats` | Aggregate counts (total, blocked, tamper, scam) |
| `GET` | `/api/analytics` | Chart data: risk distribution and daily scans |
| `GET` | `/api/threat-intel` | Live threat intelligence from PhishStats and OpenPhish (cached 5 min) |
| `POST` | `/api/contact` | Contact form submission with optional SMTP delivery |

---

## Quick start

```bash
# 1. Create and activate a virtual environment
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure (all variables are optional)
cp .env.example .env

# 4. Run the app
PYTHONPATH=src python -m quishgate.app               # http://127.0.0.1:8080
```

---

## Configuration

Copy `.env.example` to `.env` and set the values you need. The application runs without any of them.

| Variable | Default | Description |
|---|---|---|
| `QUISHGATE_HOST` | `127.0.0.1` | Bind address |
| `QUISHGATE_PORT` | `8080` | Listen port |
| `QUISHGATE_DEBUG` | `0` | Set to `1` for Flask debug mode |
| `QUISHGATE_DB` | `data/quishgate.db` | SQLite database path |
| `QUISHGATE_OTX_KEY` | *(empty)* | AlienVault OTX API key (Threat Monitor) |
| `QUISHGATE_SMTP_HOST` | *(empty)* | SMTP server hostname (contact form) |
| `QUISHGATE_SMTP_PORT` | `587` | SMTP port (STARTTLS) |
| `QUISHGATE_SMTP_USER` | *(empty)* | SMTP username |
| `QUISHGATE_SMTP_PASS` | *(empty)* | SMTP password or App Password |
| `QUISHGATE_SMTP_TO` | `bhartirishikesh16@gmail.com` | Destination address for contact messages |
| `QUISHGATE_SMTP_FROM` | *(same as SMTP_USER)* | Envelope from address |

---

## Enabling contact form email

The contact form validates and logs every submission even without SMTP. To enable real email delivery, configure SMTP in `.env`.

**Gmail (recommended for demos)**

1. Turn on 2-Step Verification for your Google account.
2. Create an App Password for "Mail" at [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords).
3. Add these lines to `.env`:

```env
QUISHGATE_SMTP_HOST=smtp.gmail.com
QUISHGATE_SMTP_PORT=587
QUISHGATE_SMTP_USER=bhartirishikesh16@gmail.com
QUISHGATE_SMTP_PASS=xxxx-xxxx-xxxx-xxxx    # 16-character App Password
QUISHGATE_SMTP_TO=bhartirishikesh16@gmail.com
QUISHGATE_SMTP_FROM=bhartirishikesh16@gmail.com
```

Without SMTP, the form shows: *"Your message was received but email delivery is not configured on this server."* It never pretends to have sent an email it did not send.

---

## Testing

```bash
pytest
```

The suite contains 67 tests.

---

## Safety and ethical use

- **Nothing is fetched, opened, or paid.** All analysis is string and structure checking.
- **Feeds are server-side only.** The Threat Monitor fetches external feeds on the server. The browser only talks to QuishGate.
- **Intended use:** education, defence, and authorised lab work only.

---

## Developer

**Rishikesh Kumar**, QuishGate developer
Cybersecurity and Software Development Enthusiast

- GitHub: [imzephyr1](https://github.com/imzephyr1)
- Email: bhartirishikesh16@gmail.com
- LinkedIn: [rishikesh-kumar-1bb422381](https://www.linkedin.com/in/rishikesh-kumar-1bb422381)