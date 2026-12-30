# KOTH Command & KOTH Swarm

## Quick Team Setup

The launcher opens without a sign-in screen. Browse available matches without
joining a team, or expand **Team setup** when you want to connect. On the computer running
the coordinator, choose **Host team** to create a new team with one member.
The host can create invites from the launcher or the Team Members page. Give
each teammate the coordinator’s LAN address and their own invite. Invites
expire after 15 minutes and can be used once. A team supports up to four
members.

Teammates select **Join with invite**, then enter their username and code.
Each member receives a private sign-in key to save for later sessions. Choose
**Sign in with key** to return. Quick hosting requires a fresh coordinator
database. Team hosts can invite teammates into any open slots.

The quick team screens require the updated coordinator. For development,
set the `KOTH_SOURCE_PYTHON` environment variable to the path of a Python
interpreter with the repository dependencies installed before starting Electron.
Electron uses that interpreter to launch the coordinator from source when a
coordinator is not already running. Shipped executables need a separate rebuild.

In **Agents**, **Start Local Monitor** publishes the member's machine health
without requesting task leases. The **Hills** page lets the host register one
flag for team hill verification. The coordinator stores the digest and leaves
submission to the competition's scoring interface.

[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20(x64)-blue.svg)](#)
[![Tests](https://img.shields.io/badge/tests-43%2F43%20passing-brightgreen.svg)](#)
[![Frontend](https://img.shields.io/badge/desktop-Electron%20%7C%20React%2018%20%7C%20Vite-6BADEB.svg)](#)
[![Backend](https://img.shields.io/badge/backend-Python%203.13%20%7C%20FastAPI%20%7C%20SQLite%20WAL-172536.svg)](#)
[![Architecture](https://img.shields.io/badge/architecture-Central%20Server%20%2B%20Unified%20Participant%20Desktops-2878C8.svg)](#)

**KOTH Command** is an enterprise cybersecurity operations platform and autonomous multi-agent swarm orchestration center designed for **King of the Hill (KOTH)** and **Red Team vs Blue Team** attack/defense competitions.

The platform provides a **Unified Full Desktop Client Architecture for every team member**:
- Every participant, including the team leader and all teammates, installs the **exact same complete KOTH Command Windows desktop application** (`KOTH-Command-Setup.exe`).
- **Central Server PC**: Hosts the authoritative coordinator engine (`koth-coordinator.exe`) and centralized SQLite database (`koth_swarm.db` with WAL mode) on `0.0.0.0:5000`.
- **Participant Desktop PCs**: Connect over LAN to the central server. Never access SQLite directly.
- **Role-Based Accounts & Anti-Impersonation**: Each participant logs into their individual account; the backend binds each session to its authorized agent identity (`agent-01` to `agent-04`) and target hill.
- **Integrated Local Agent Worker**: Each desktop client can run its assigned local worker directly from the UI with a single click, streaming authentic `psutil` hardware telemetry and executing authorized tasks.

---

## Table of Contents

- [Architectural Invariants & Core Design](#architectural-invariants--core-design)
- [Five-PC Distributed LAN Architecture](#five-pc-distributed-lan-architecture)
- [Application Workspace & UI](#application-workspace--ui)
- [Competition Engine & 4-Step Wizard](#competition-engine--4-step-wizard)
- [Participant-Facing Operational Features](#participant-facing-operational-features)
- [Independent Per-Agent LLM Advisory Layer](#independent-per-agent-llm-advisory-layer)
- [Production Release Deliverables & Binaries](#production-release-deliverables--binaries)
- [Quickstart: Central PC & Remote Worker Deployment](#quickstart-central-pc--remote-worker-deployment)
- [Verification & Test Suite](#verification--test-suite)
- [Repository Structure](#repository-structure)
- [Documentation Index](#documentation-index)

---

## Architectural Invariants & Core Design

KOTH Command enforces non-negotiable security boundaries that guarantee safety, predictability, and compliance during live cybersecurity competitions:

1. **Advisory-Only LLMs**: Large Language Models (Anthropic Claude, Google Gemini, OpenAI GPT, Ollama/vLLM) possess **ZERO direct execution authority** and **NO raw shell access**. Proposed tactical decisions are strictly advisory.
2. **4-Stage Deterministic Execution Gate**: Every proposed action must pass through an authoritative four-stage authorization gate before execution:
   $$\text{Policy Authorization} \longrightarrow \text{Registry Authorization} \longrightarrow \text{Task Authorization} \longrightarrow \text{Final Execution Gate}$$
3. **Deterministic Fail-Safe SAFE HOLD**: If LLM providers fail, experience network timeouts, disagree, or trip circuit breakers, the swarm immediately falls back to a deterministic, rule-based defensive hold policy.
4. **Authoritative Centralization & Zero Worker DB State**: The Central PC retains complete, authoritative state in SQLite with Write-Ahead Logging (WAL). Remote agent workers maintain zero local database files; they receive leases, report telemetry, and transmit findings exclusively over authenticated REST APIs.
5. **Role-Based Scope & Hill Mapping**: Agents are strictly restricted to their authorized target hills and scopes. Unauthorized lateral commands or impersonation attempts are rejected with `HTTP 403 Forbidden`.
6. **Enterprise Desktop Light Theme**: The desktop user interface follows a restrained, professional enterprise aesthetic (`#F4F7FB` background, `#172536` typography, `#6BADEB` / `#2878C8` accents, `#E2E8F0` borders) built on React 18, Tailwind CSS, and Electron.

---

## Five-PC Distributed LAN Architecture

KOTH Command is engineered to operate seamlessly across a standard five-PC local area network (Ethernet, Wi-Fi hotspot, or private competition subnet) without requiring external internet or third-party cloud infrastructure.

```
+===================================================================================+
|                              CENTRAL OPERATIONS PC                                |
|                                                                                   |
|  +-----------------------------------------------------------------------------+  |
|  |                     KOTH Command Desktop Application                        |  |
|  |              (Electron 28 + React 18 + Vite Enterprise UI)                  |  |
|  +-----------------------------------------------------------------------------+  |
|  |                authoritative Coordinator Engine (koth-coordinator.exe)       |  |
|  |    * REST API & Event Engine (0.0.0.0:5000)   * Swarm Task Manager          |  |
|  |    * SQLite WAL Persistence (koth_swarm.db)   * Network Info & Reachability |  |
|  |    * Real-Time Heartbeat & Telemetry Monitor  * Multi-Agent Coordination Hub|  |
|  +-----------------------------------------------------------------------------+  |
+===================================================================================+
                                         ^
          LAN Network Traffic (HTTP/REST / Optional TLS) on Port 5000
                                         v
   +--------------------+  +--------------------+  +--------------------+  +--------------------+
   |    REMOTE PC 1     |  |    REMOTE PC 2     |  |    REMOTE PC 3     |  |    REMOTE PC 4     |
   |      agent-01      |  |      agent-02      |  |      agent-03      |  |      agent-04      |
   | Team Leader / Coord|  | Specialist Worker  |  | Specialist Worker  |  | Specialist Worker  |
   |   Assigned: Hill 1 |  |   Assigned: Hill 2 |  |   Assigned: Hill 3 |  |   Assigned: Hill 4 |
   +--------------------+  +--------------------+  +--------------------+  +--------------------+
   | koth-agent-worker  |  | koth-agent-worker  |  | koth-agent-worker  |  | koth-agent-worker  |
   | Standalone Binary  |  | Standalone Binary  |  | Standalone Binary  |  | Standalone Binary  |
   +--------------------+  +--------------------+  +--------------------+  +--------------------+
```

### Team Roster & Default Hill Mapping

| Machine | Agent ID | Default Role | Hill Assignment | Primary Capabilities |
|---|---|---|---|---|
| **Remote PC 1** | `agent-01` | **Team Leader / Coordinator** | **Hill 1** | Coordination, reconnaissance dispatch, hill defense |
| **Remote PC 2** | `agent-02` | **Specialist Worker** | **Hill 2** | Service vulnerability scanning, exploit dispatch |
| **Remote PC 3** | `agent-03` | **Specialist Worker** | **Hill 3** | Privilege escalation, credential auditing, patching |
| **Remote PC 4** | `agent-04` | **Specialist Worker** | **Hill 4** | Host hardening, firewall rules, service recovery |

### Team Registration & Credential Issuance
The Team Leader registers the entire 4-member roster in a single atomic transaction via `/api/team/register-four`:
- Generates high-entropy participant tokens for all 4 agents.
- Automatically assigns Hill 1 through Hill 4.
- Generates one-click enrollment commands for each teammate.

---

## Application Workspace & UI

The KOTH Command desktop application separates competition orchestration into a two-layer workflow:

```
[ Application Startup ]
          │
          ▼
┌─────────────────────────────────────────┐
│     LAYER 1: COMPETITION LAUNCHER       │
│  - Application Landing & Status Banner  │
│  - Select: KOTH or Red vs Blue          │
│  - 4-Step Competition Creation Wizard   │
│  - Join Active LAN Competition Lobby    │
└───────────────────┬─────────────────────┘
                    │ (Launch / Join)
                    ▼
┌─────────────────────────────────────────┐
│     LAYER 2: PARTICIPANT WORKSPACE      │
│  - Real-Time 4-Agent Monitoring Panel   │
│  - Central Server LAN Connection Banner │
│  - Live Event Feed & Severity Filtering │
│  - Swarm Multi-Agent Coordination Hub   │
│  - Hill Status & Flag Submission Portal │
└─────────────────────────────────────────┘
```

---

## Competition Engine & 4-Step Wizard

Competitions are configured through a streamlined, strict 4-step wizard:

### Step 1: Mode & Format Selection
Select between exactly two distinct competition architectures:
- **KOTH (King of the Hill)**:
  - Formats: *Single-Hill*, *Multi-Hill*, *Team-vs-Team*, *Elimination*, *Timed*.
- **Red Team vs Blue Team**:
  - Opposing sides within the same match contesting shared or asymmetric targets.
  - Formats: *Classic*, *Multi-Team*, *Multi-Hill*, *Elimination*, *Timed*, *Continuous Attack and Defense*.

### Step 2: Target Hills Configuration
Configure the authorized hills and target environments:
- Supported Hill Types: **Linux**, **Windows**, **Web Application**, **Database**, **Network**, **Active Directory**, **Cloud Security**, **Container / Kubernetes**, **Forensics / Incident Response**.
- Define target IP addresses, ports, authorized scope, and initial ownership.

### Step 3: Review Configuration
A concise audit summary displaying competition parameters, rules of engagement, and hill targets with back/continue validation.

### Step 4: Launch & Deploy
Authoritative activation of the match:
- Initializes competition state machine in the SQLite database.
- Transitions the coordinator into active phase (`ATTACK` or `DEFENSE`).
- Exposes task queues to registered worker agents.

---

## Participant-Facing Operational Features

Designed specifically for competition participants and team operators:

### 1. Real-Time Agent Monitoring Panel
- **Status Badges**: Online, Busy, Idle, Stale, Disconnected.
- **Hardware Telemetry**: Real-time CPU % and Memory % collected via `psutil`.
- **Assigned Hill & Scope**: Clear indicators of authorized target infrastructure.
- **Connection Health**: Live heartbeat tracking with staleness detection (stale at >30s, disconnected at >60s).
- **Execution Progress**: Displays currently executing task, pending queue, and completed task counters.

### 2. Central Server LAN Connection Banner
Embedded at the top of the participant workspace:
- **Server Address**: Displays the authoritative LAN IP (e.g. `http://192.168.1.100:5000`).
- **Hostname & Reachability**: Validates socket reachability and ping responsiveness.
- **Connected Roster**: Live counter of connected agents (`X / 4 connected`).
- **Join Commands**: Expandable drawer with pre-formatted copy-and-paste commands for teammates:
  ```powershell
  .\koth-agent-worker.exe --enroll --server http://192.168.1.100:5000 --team null_warriors --agent agent-02 --token 1001
  ```

### 3. Live Notifications & Event Feed
- **Streaming Operational Events**: Hill captures, defense alerts, service health drops, task failures, and high-confidence advisories.
- **Severity Badging**: Color-coded markers for `CRITICAL`, `WARNING`, `INFO`, and `SUCCESS`.
- **Interactive Controls**: Filter by severity, search event messages, and acknowledge alerts.

### 4. Multi-Agent Swarm Coordination Hub
- **Direct Messaging**: Peer-to-peer and team-wide broadcast messaging across agents.
- **Findings Broadcast**: Instantly share captured credentials, discovered open ports, or patch diffs across teammates.
- **Dynamic Task Reassignment**: Team leader can reassign active tasks or target hills with automatic authorization re-fencing.

---

## Independent Per-Agent LLM Advisory Layer

Each of the four swarm agents maintains completely independent and sovereign LLM provider configuration:

- **Supported Providers**: Anthropic Claude, Google Gemini, OpenAI GPT, and Local Custom API (Ollama, vLLM, LM Studio).
- **Strict Isolation & RBAC**: Cross-agent configuration reads and writes are blocked by backend policy (`HTTP 403 Forbidden`). Agent 02 cannot inspect or overwrite Agent 01's credentials.
- **Zero Secret Leakage**: API keys and tokens are stored securely in SQLite, masked in all UI views and API payloads (`sk-...1234`), and automatically redacted from logs via regex scrubbers.
- **Benign Safe Probes**: Provider connectivity tests execute a lightweight ping-pong query. Competition flags, passwords, private keys, and target IPs are never transmitted to external model endpoints.

---

## Production Release Deliverables & Binaries

KOTH Command includes pre-compiled, production-ready executables for 64-bit Windows environments:

| Deliverable | Location | Size | Target Host | Description |
|---|---|---|---|---|
| **KOTH Command Unified Desktop Installer** | `dist-installer/KOTH-Command-Setup.exe` | 110.2 MB | **All PCs** | Official NSIS Windows desktop installer for Central Server and all Participant Client PCs. Bundles both coordinator and agent worker. |
| **Agent Worker Package** | `dist-installer/KOTH-Agent-Worker-v1.0.0-win-x64.zip` | ~13.9 MB | **Headless PCs** | Standalone ZIP containing `koth-agent-worker.exe`, enrollment wizard, and startup batch files for terminal environments. |
| **Standalone Coordinator Executable** | `backend-dist/koth-coordinator.exe` | 17.32 MB | **Central PC** | PyInstaller-compiled coordinator binary. Zero Python installation required. Listens on `0.0.0.0:5000`. |
| **Standalone Worker Executable** | `agent-worker-dist/koth-agent-worker.exe` | 13.50 MB | **All PCs** | PyInstaller-compiled agent worker binary. Independent execution runtime. |
| **Portable Unpacked Desktop App** | `dist-installer/win-unpacked/` | ~310 MB | **All PCs** | Unpacked portable application directory for direct execution without running the installer. |

---

## Quickstart: Unified Desktop Deployment on Every PC

### Prerequisites
- **Operating System**: Windows 10 or Windows 11 (64-bit).
- **Network**: All five PCs connected to the same LAN (Ethernet switch, Wi-Fi router, or event hotspot).

---

### Step 1: Central Operations PC Setup (Host)

1. **Install KOTH Command**:
   Run `KOTH-Command-Setup.exe` and complete the installation wizard.
2. **First-Launch Server Setup**:
   - When the setup wizard appears, select **Host Server**.
   - Confirm Service Port: `5000`.
   - Click **Start Central Server**.
   - Note the primary LAN IP displayed in the banner (e.g. `192.168.1.50`).
3. **Allow Inbound Port 5000 in Windows Firewall**:
   Open PowerShell as Administrator on the Central PC and run:
   ```powershell
   netsh advfirewall firewall add rule name="KOTH Central Coordinator" dir=in action=allow protocol=TCP localport=5000
   ```
4. **Register Team Squad**:
   Click **Register 4-Member Team** and create the squad credentials for `alice_leader` (Agent 01), `bob_recon` (Agent 02), `charlie_exploit` (Agent 03), and `diana_defense` (Agent 04).

---

### Step 2: Participant Desktop PCs Setup (Teammate PCs 1 through 3)

1. **Install KOTH Command**:
   Run the exact same `KOTH-Command-Setup.exe` on each teammate laptop.
2. **Connect to Central Server**:
   - On first launch, select **Participant Client**.
   - Enter the Central Server LAN IP (e.g. `192.168.1.50`) and port `5000`.
   - Click **Test Connection** to verify latency, then click **Connect to Central Server**.
   - *Note: In Client mode, no local coordinator is started and no local SQLite database is created.*
3. **Log In with Individual Account**:
   - PC 2: Log in as `bob_recon` (assigned `agent-02`, Hill 2).
   - PC 3: Log in as `charlie_exploit` (assigned `agent-03`, Hill 3).
   - PC 4: Log in as `diana_defense` (assigned `agent-04`, Hill 4).
4. **Launch Local Agent Worker**:
   - In the sidebar, navigate to **Agent Monitoring**.
   - Click the green **Start Local Worker** button on the "Local Agent Worker on this PC" card.
   - The worker starts in the background, transmits live CPU/RAM metrics, sends heartbeats, and polls for authorized hill tasks!

   *The wizard tests network reachability, verifies credentials with the server, and saves the configuration securely to `agent_config.json`.*

3. **Start the Agent Worker Daemon**:
   Double-click `run_agent.bat` (or execute `koth-agent-worker.exe`).
   The agent worker immediately:
   - Connects to the Central Coordinator.
   - Transmits live hardware metrics (CPU %, Memory %) and heartbeats every 5 seconds.
   - Automatically polls and executes assigned tasks for its authorized hill.
   - Automatically reconnects if temporary network interruptions occur.

---

## Verification & Test Suite

The platform includes a comprehensive, automated regression test suite covering the 5-PC LAN architecture, participant monitoring, notifications, coordination, and per-agent LLM isolation:

```powershell
# Activate Python environment
.\venv\Scripts\Activate.ps1

# Run verified production test suite
python -m pytest tests/test_full_desktop_client_architecture.py tests/test_lan_five_pc_deployment.py tests/test_participant_features.py tests/test_agent_llm_config.py -v
```

### Verified Test Results (43/43 Passing)

```text
============================= test session starts =============================
platform win32 -- Python 3.13.7, pytest-9.1.1
collected 43 items

tests/test_full_desktop_client_architecture.py::test_01_central_server_persistence_and_no_client_db PASSED
tests/test_full_desktop_client_architecture.py::test_02_four_member_squad_registration_and_distinct_logins PASSED
tests/test_full_desktop_client_architecture.py::test_03_impersonation_rejection_across_participants PASSED
tests/test_full_desktop_client_architecture.py::test_04_role_based_leader_gates PASSED
tests/test_full_desktop_client_architecture.py::test_05_shared_workspace_synchronization_across_four_clients PASSED
tests/test_full_desktop_client_architecture.py::test_06_local_agent_worker_heartbeats_and_telemetry PASSED
tests/test_full_desktop_client_architecture.py::test_07_cross_client_coordination_messaging PASSED
tests/test_full_desktop_client_architecture.py::test_08_client_disconnection_and_reconnection_resilience PASSED
tests/test_full_desktop_client_architecture.py::test_09_coordinator_restart_resilience_with_persistent_sqlite PASSED
tests/test_lan_five_pc_deployment.py::test_lan_ip_discovery_and_network_info PASSED
tests/test_lan_five_pc_deployment.py::test_four_member_team_registration PASSED
tests/test_lan_five_pc_deployment.py::test_agent_enrollment_and_authentication PASSED
tests/test_lan_five_pc_deployment.py::test_impersonation_rejection PASSED
tests/test_lan_five_pc_deployment.py::test_heartbeat_staleness_and_disconnect_detection PASSED
tests/test_lan_five_pc_deployment.py::test_agent_reconnect_resilience PASSED
tests/test_lan_five_pc_deployment.py::test_task_lease_expiration_and_reallocation PASSED
tests/test_lan_five_pc_deployment.py::test_duplicate_task_execution_prevention PASSED
tests/test_participant_features.py::test_agent_monitoring_endpoint PASSED
tests/test_participant_features.py::test_event_feed_endpoint PASSED
tests/test_participant_features.py::test_event_feed_filtering PASSED
tests/test_participant_features.py::test_event_acknowledgment PASSED
tests/test_participant_features.py::test_coordination_message_endpoint PASSED
tests/test_participant_features.py::test_coordination_message_retrieval PASSED
tests/test_participant_features.py::test_coordination_message_authorization PASSED
tests/test_participant_features.py::test_monitoring_reflects_new_heartbeat PASSED
tests/test_participant_features.py::test_coordination_requires_text PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_crud PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_secret_masking PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_cross_agent_isolation PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_test_connectivity PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_redact_secrets PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_defaults PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_invalid_provider PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_invalid_agent_id PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_missing_required_fields PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_temperature_bounds PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_empty_api_key_update PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_persistence PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_get_for_agent PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_delete PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_export_import PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_concurrent_access PASSED
tests/test_agent_llm_config.py::test_agent_llm_config_malformed_json PASSED

============================= 43 passed in 13.56s =============================
```

---

## Repository Structure

```text
koth-ai-main/
├── agent/                         # Core Swarm & Agent Logic
│   ├── defense/                   # Defensive monitoring, firewalling, and patcher
│   ├── attack/                    # Target reconnaissance and authorized exploit dispatch
│   ├── llm/                       # Independent per-agent LLM adapters & secret redactor
│   ├── security/                  # Deterministic 4-stage execution gate & policy engine
│   ├── swarm/                     # Swarm Coordinator, Task Manager, and Heartbeat Monitor
│   ├── telemetry.py               # Live hardware (psutil) and network telemetry normalization
│   └── worker_main.py             # Agent worker client with auto-reconnect & task execution
├── desktop/                       # Electron & React 18 Desktop Operations Center
│   ├── electron/                  # Electron main process & IPC lifecycle management
│   ├── src/                       # React 18 frontend (Components, Hooks, Services)
│   │   ├── components/            # Server Setup, Agent Monitoring, Coordination views
│   │   ├── services/              # API clients and WebSocket synchronization
│   │   └── index.css              # Enterprise light theme design tokens
│   └── package.json               # Desktop dependencies and build scripts
├── backend-dist/                  # Compiled Authoritative Coordinator Binary
│   └── koth-coordinator.exe      # Standalone PyInstaller coordinator binary (17.32 MB)
├── agent-worker-dist/             # Compiled Standalone Remote Agent Worker Binary
│   └── koth-agent-worker.exe      # Standalone PyInstaller agent worker binary (13.50 MB)
├── dist-installer/                # Production Distribution Packages
│   ├── KOTH-Command-Setup.exe     # Unified Windows Desktop Installer (110.2 MB)
│   └── KOTH-Agent-Worker-v1.0.0-win-x64.zip # Headless worker distribution archive (13.9 MB)
├── scripts/                       # Operational & Administrative Utilities
│   ├── generate_lan_cert.py       # Root CA & Server TLS Certificate generator for LAN
│   ├── backup_database.ps1        # Atomic SQLite WAL database backup script
│   └── package_release.py         # Automated release packager and integrity validator
├── tests/                         # Automated Pytest Regression Test Suites
│   ├── test_full_desktop_client_architecture.py # Unified desktop multi-client tests
│   ├── test_lan_five_pc_deployment.py           # 5-PC distributed LAN deployment integration tests
│   ├── test_participant_features.py             # Monitoring, notifications, and coordination tests
│   └── test_agent_llm_config.py                 # Independent LLM configuration and isolation tests
├── FIVE_PC_LAN_DEPLOYMENT_GUIDE.md# Complete 5-PC deployment guide & network topology
├── DEPLOYMENT.md                  # Central server production setup & operations manual
├── LAN_AGENT_SETUP.md             # Remote teammate laptop setup & enrollment manual
├── LAN_QUICKSTART.md              # Dynamic IP discovery and event LAN quickstart
├── BACKUP_RECOVERY.md             # SQLite WAL backup & disaster recovery procedure
├── RELEASE_VERIFICATION_REPORT.md # Production release audit and verification report
└── README.md                      # This comprehensive documentation file
```

---

## Documentation Index

For in-depth operational instructions, consult the detailed documentation:

- [5-PC LAN Deployment Guide](file:///c:/koth-ai-main/FIVE_PC_LAN_DEPLOYMENT_GUIDE.md): Network configuration, switch setup, firewall rules, and end-to-end multi-PC testing.
- [Central Server Production Deployment Manual](file:///c:/koth-ai-main/DEPLOYMENT.md): Step-by-step instructions for configuring and hosting the central coordinator.
- [Remote Agent PC Setup Guide](file:///c:/koth-ai-main/LAN_AGENT_SETUP.md): Teammate onboarding, credentials configuration, and worker execution.
- [Dynamic LAN Quickstart](file:///c:/koth-ai-main/LAN_QUICKSTART.md): Zero-config dynamic IP discovery and TLS cert generation for event hotspots.
- [Backup & Disaster Recovery Guide](file:///c:/koth-ai-main/BACKUP_RECOVERY.md): Atomic SQLite WAL backup procedures, automated scripts, and point-in-time recovery.
- [Release Verification Report](file:///c:/koth-ai-main/RELEASE_VERIFICATION_REPORT.md): Audit report of the production binaries, installer verification, and test execution matrix.

---

## License & Compliance

This platform is engineered strictly for authorized educational, corporate, and competitive cybersecurity competitions adhering to predefined Rules of Engagement (RoE). Automated actions and security testing are strictly restricted to explicitly designated, authorized target hills. Arbitrary host scanning, unauthorized lateral movement, and out-of-scope command injection are unconditionally blocked by deterministic execution gates.
