# PS2 PKI Agent Security System

A local-only sandbox implementation for Praxis PS2: Preventive & Reactive Agentic Security for PKI.

## What it includes

- Local sandbox CA and 30 mock X.509 certificates (good and intentionally flawed).
- Scanner Agent: inventory, certificate metadata, TLS checks against the local demo endpoint only, and deterministic findings.
- Risk Analyst Agent: severity-based score, prioritisation and plain-language explanations. The LLM is not allowed to create findings.
- Responder Agent: incident workflow with explicit human approval, local sandbox revocation, replacement certificate issuance, local demo-server deployment, verification, and mock owner notification.
- Mock Certificate Transparency feed and rogue-certificate detection.
- Hash-chained audit trail.
- Dashboard for inventory, findings, health score, incidents, approvals, CT feed and audit history.

## Requirements

- Python 3.11 or newer (Python 3.12 recommended).
- Windows, macOS or Linux.

## Run on Windows (PowerShell)

```powershell
cd path\to\PS2_PKI_Agent_System
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

If PowerShell blocks activation, run this only in that terminal:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Then open http://127.0.0.1:8000

## First run

The application creates its local sandbox CA, SQLite database, demo certificates and mock CT feed automatically. Use **Run preventive scan** to refresh findings.

## Demo flow

1. Open Dashboard and run a preventive scan.
2. Review the certificate inventory, risk score and findings.
3. Open CT Monitor and review the local mock feed; unknown/unapproved entries are flagged.
4. In Incidents, create a simulated compromise for a managed demo certificate.
5. Approve the pending action using the approval control.
6. The Responder issues a replacement from the local sandbox CA, marks the old certificate revoked in the local registry, deploys the replacement to the local mock service, verifies it, and records a mock notification.
7. Review the incident timeline and hash-chained audit log.

## Safety and scope

- This app binds to `127.0.0.1` and only inspects its own local sandbox data and local demo TLS endpoint.
- It does not scan public IPs/domains or revoke real-world certificates.
- Revocation is represented in the local sandbox registry; it is not OCSP/CRL publication.
- The renewal workflow is sandbox CA issuance, not a public ACME provider integration. The interface labels it clearly.
- Deployment targets only the bundled local mock service.
- Notifications are recorded as mock events; no email/chat is sent.
- The CT feed is local mock data, not a live crt.sh query.
- Do not add real private keys or production certificates.

## Architecture

- `app/scanner_agent.py`: deterministic inventory and rule checks.
- `app/risk_analyst_agent.py`: weighted health score and prioritisation.
- `app/responder_agent.py`: approval-gated sandbox remediation.
- `app/pki.py`: local CA and certificate operations.
- `app/audit.py`: append-only hash chain.
- `app/main.py`: API and orchestration.
- `app/static/index.html`: dashboard.

## Health score

Starts at 100. Deduct per open finding:
- Critical: 20
- High: 10
- Medium: 5
- Low: 2

Score is clamped to 0–100. Multiple findings can accumulate. This is a documented demo formula, not an industry certification.

## Troubleshooting

- If port 8000 is busy, use `--port 8001` and open http://127.0.0.1:8001.
- Keep the terminal running while using the dashboard. Stop with Ctrl+C.
- If the app fails to import `cryptography`, activate the project's `.venv` and install `requirements.txt` there.


## Ollama-powered APEX AI Assistant

The dashboard includes a chat panel that reads the latest stored scan findings, certificate inventory, risk summary and incident status from the application database on each request. Run **Run preventive scan** to refresh the scanner data before asking about recent certificate changes. It defaults to `llama3.2:3b`, so no additional model download is required if you already have that model installed. Replies are constrained to short answers. The model only explains data: it cannot change certificates or approve actions.

### Run Ollama locally

1. Install Ollama from https://ollama.com/download.
2. In a terminal, download the recommended model:

   ```powershell
   ollama pull llama3.2:3b
   ```

3. Start Ollama (the desktop app normally starts the local service). Confirm its API is available at `http://127.0.0.1:11434`.
4. In another terminal, start this project from its root folder:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\.venv\Scripts\Activate.ps1
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```

5. Open `http://127.0.0.1:8000`, run a scan, then choose **Explain with AI** beside a finding.

Optional environment settings: `OLLAMA_URL` (default `http://127.0.0.1:11434`) and `OLLAMA_MODEL` (default `llama3.2:3b`). Set these before starting Uvicorn if using a different local Ollama endpoint or model.

### Human approval is still mandatory

The assistant can create an approval request for a managed sandbox finding, but it does not perform remediation. After the request is created, the operator must open **Incidents & approvals** and explicitly choose **Approve & remediate**. Rejecting the request leaves the certificate unchanged. Imported public certificates are scan-only.

### Deployment note

This configuration is intended for a local demonstration. A deployed website cannot reach Ollama at `127.0.0.1` on your laptop. For public hosting, configure `OLLAMA_URL` to a securely hosted, network-reachable Ollama service and protect that service and the APEX backend with appropriate authentication and access controls. Do not expose Ollama's unauthenticated API port directly to the public internet.


## Remediation environments

- **Sandbox Correction** is available and remains approval-gated. The current responder only replaces certificates in the local sandbox registry.
- **Live Correction** now has a concrete provider adapter for Certbot / Let's Encrypt. It is disabled by default and only becomes available when Certbot is installed and the operator configures an explicit certificate-name allowlist, hostname mapping, and administrator approval token.
- A live request creates a pending approval only. The approver must provide their name, the administrator token, and type `RENEW LIVE CERTIFICATE`. Only then does the adapter run a Certbot dry-run, invoke `certbot renew --cert-name <allowlisted-name> --non-interactive`, and verify the certificate served on the mapped hostname over TLS port 443. It records success/failure in the audit log.
- This is a renewal integration, not a universal fix for every certificate finding. It does not automatically change DNS, firewall rules, web-server configuration, private keys, or unrelated PKI providers. Configure Certbot deploy hooks to reload the relevant web service after a successful renewal. The app must run on the authorized host that has Certbot and permission to renew the selected certificate.
- To enable it, set these environment variables **on the authorized production host only** before starting the app (example values are placeholders):

  ```powershell
  $env:PKI_LIVE_ENABLED="true"
  $env:PKI_LIVE_ALLOWED_CERT_NAMES="example.com"
  $env:PKI_LIVE_CERT_HOSTS="example.com=www.example.com"
  $env:PKI_LIVE_APPROVAL_TOKEN="replace-with-a-long-random-secret"
  # Optional if certbot is not on PATH:
  $env:CERTBOT_BIN="C:\path\to\certbot.exe"
  ```

  On Linux, use the equivalent exported environment variables and the installed `certbot` executable. Never commit the approval token or production credentials to Git. Keep the app behind authenticated access and a firewall; the built-in approver token is an additional approval control, not a replacement for full user authentication/RBAC. Live renewal is unavailable until every required setting and the Certbot executable are present.


## AI Developer Studio (local web interface)

Open `http://127.0.0.1:8000/studio` while the PKI application is running. The Studio provides a browser-based editor for a limited allowlist of UI and analysis files, plus an AI change proposal workflow. It supports local Ollama (default `llama3.2:3b`) and an optional OpenAI API key entered per request. OpenAI API usage is separate from a ChatGPT subscription; the key is sent only for that request and is not written to project files.

AI-generated edits are shown for review and require an explicit Apply action. Backups are written to `.studio_backups/`. The allowlist intentionally excludes `app/main.py`, private keys, certificate files, databases, secrets, `app/responder_agent.py`, `app/live_certbot.py`, and other remediation/approval logic. This is a local development interface, not a hosted cloud IDE and not an automatic deployment system. Keep the app bound to `127.0.0.1`; do not expose the Studio to the public internet.
