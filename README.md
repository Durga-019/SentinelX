# SentinelX — AI-Powered Security Operations Platform

SentinelX is a full-stack, AI-assisted Security Operations Center (SOC) platform built to ingest multi-source telemetry, detect threats using correlation rules and MITRE ATT&CK mapping, generate AI-driven alert explanations, orchestrate incident response playbooks, and enrich events against threat intelligence feeds.

---

## Architecture

```mermaid
flowchart LR
    Sources["Log Sources (Firewall, IDS, Windows Server)"] -->|Ingest Telemetry| Backend["FastAPI Backend (:8000)"]
    Browser["SOC Analyst Browser"] -->|HTTP / WebSocket :3000| Nginx["Nginx Reverse Proxy & React SPA"]
    Nginx -->|"/api & /ws Proxy"| Backend
    Backend -->|Async SQLAlchemy| DB[("PostgreSQL 15 (:5432)")]
    Backend -->|Cache, Queues & PubSub| Redis[("Redis 7 (:6379)")]
    Backend -->|Threat Triage & Explanations| AI["AI Triage & Correlation Engine"]
```

---

## Features

- **Multi-Source Log Ingestion & Normalization**: Collects and normalizes events from firewalls, network IDS (Suricata), and Windows Server/Sysmon logs.
- **Detection Engine & MITRE ATT&CK Mapping**: Scores security alerts (0–100 risk score) and maps detections to MITRE ATT&CK tactics and techniques.
- **AI-Powered Alert Triage**: Produces clear, analyst-ready explanations summarizing attack context, threat intel hits, and recommended containment steps.
- **Incident Case Management**: Correlates related security events into prioritized incidents with full timeline tracking.
- **SOAR / Response Playbooks**: Supports human-in-the-loop approval and execution of response actions (`block_ip`, `isolate_host`, `disable_user`).
- **Threat Intelligence Enrichment**: Cross-references source/destination IPs, domains, and file hashes against reputation feeds.
- **Role-Based Access Control (RBAC)**: JWT authentication supporting `admin` and `analyst` roles.

---

## Tech Stack

| Layer | Technology |
| --- | --- |
| **Backend API** | Python, FastAPI, Uvicorn, Async SQLAlchemy, Pydantic |
| **Frontend UI** | React, TypeScript/JavaScript, Nginx |
| **Database** | PostgreSQL 15 (`pgcrypto`, JSONB, indexed time-series tables) |
| **Cache & Broker** | Redis 7 (session caching, rate limiting, real-time pub/sub) |
| **Infrastructure** | Docker, Docker Compose, Nginx reverse proxy, GNU Make |

---

## Quick Start (Docker Compose)

1. **Navigate to the project root** (`sentinelx/`):
   ```bash
   cd sentinelx
   ```

2. **Review environment variables** in `.env` (preconfigured defaults work out of the box for local deployment).

3. **Build and start all services**:
   ```bash
   docker compose up -d --build
   ```
   *(Or using the Makefile: `make up`)*

4. **Verify service health**:
   ```bash
   docker compose ps
   ```

5. **Access SentinelX**:
   - **Web Dashboard**: [http://localhost:3000](http://localhost:3000)
   - **Backend API**: [http://localhost:8000](http://localhost:8000)
   - **Interactive OpenAPI / Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)

---

## Default Credentials

The database initializes automatically via `db/init.sql` with two pre-seeded accounts:

| Role | Email | Password |
| --- | --- | --- |
| **Administrator** | `admin@sentinelx.io` | `admin123` |
| **SOC Analyst** | `analyst@sentinelx.io` | `analyst123` |

> **Security Notice**: Change `SECRET_KEY`, database passwords, and default user credentials before deploying to any non-local or production environment.

---

## API Documentation Overview

All backend endpoints are served on port `8000` and proxied by Nginx through `/api` on port `3000`:

| Domain | Base Path | Key Capabilities |
| --- | --- | --- |
| **Health** | `/health` | Service readiness, PostgreSQL & Redis connectivity checks |
| **Authentication** | `/api/auth` | JWT login (`/login`), token refresh, current user profile (`/me`) |
| **Log Sources** | `/api/sources` | Register, configure, and monitor Firewall/IDS/Windows collectors |
| **Security Events** | `/api/events` | Ingest raw logs, filter by IP/type/severity/time range |
| **Alerts** | `/api/alerts` | List prioritized alerts, assign analysts, update triage status, trigger AI explanation |
| **Incidents** | `/api/incidents` | Create/manage incidents, link security events, track investigation timelines |
| **Response Actions** | `/api/responses` | Propose, approve, and execute containment actions (`block_ip`, `isolate_host`, `disable_user`) |
| **Threat Intel** | `/api/threat-intel` | Lookup and manage malicious IPs, domains, hashes, and reputation scores |

---

## Screenshots

> *Screenshots placeholder — add UI captures after running the frontend dashboard.*

| View | Preview |
| --- | --- |
| **SOC Overview Dashboard** | `![SOC Dashboard](docs/screenshots/dashboard.png)` *(coming soon)* |
| **Alert Triage & AI Explanation** | `![Alert Triage](docs/screenshots/alerts.png)` *(coming soon)* |
| **Incident Investigation & Response** | `![Incident Response](docs/screenshots/incidents.png)` *(coming soon)* |

---

## Development Setup

### Prerequisites
- Docker & Docker Compose v2+
- Python 3.11+ (for local backend development)
- Node.js 18+ (for local frontend development)

### Using the Makefile
```bash
make build    # Build Docker images
make up       # Start all containers in detached mode
make logs     # Tail logs across all services
make seed     # Re-run db/init.sql safely against PostgreSQL
make test     # Run backend pytest suite inside container
make down     # Stop containers and remove network
make clean    # Stop containers and remove persistent volumes
```

### Local Backend Development
```bash
# Start only infrastructure dependencies (PostgreSQL & Redis)
docker compose up -d db redis

# Create virtual environment and install backend dependencies
cd backend
python -m venv .venv
source .venv/bin/activate  # On Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Point DATABASE_URL / REDIS_URL to localhost and start FastAPI with hot reload
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Local Frontend Development
```bash
cd frontend
npm install
npm run dev
```

---

## Project Structure

```text
sentinelx/
├── .env                  # Default environment variables for all services
├── .gitignore            # Git ignore rules for Python, Node, Docker, and IDEs
├── Makefile              # Operational shortcuts (build, up, down, logs, seed, test, clean)
├── README.md             # Project documentation
├── docker-compose.yml    # Multi-service orchestration (backend, frontend, db, redis)
├── db/
│   └── init.sql          # PostgreSQL 15 schema, indexes, and realistic SOC seed data
├── nginx/
│   └── nginx.conf        # Nginx reverse proxy (/api & /ws -> backend) and SPA config
├── backend/              # FastAPI backend application & tests
└── frontend/             # React frontend application
```

---

## License

This project is licensed under the **MIT License**. See the `LICENSE` file or repository metadata for details.
