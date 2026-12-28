# Local Setup and Working Verification Guide

## 1. Purpose

This is the single operational guide for installing, starting, and checking the Validating Webhook project on a developer machine. Follow the sections in order. The verification steps use the bundled sample AdmissionReview files and the application's HTTP endpoints; they do not require a separate test framework.

The analyzer has **15 grouped policy checks**: POD-01 through POD-13, NET-14, and RBAC-15. A grouped check can inspect multiple related fields but returns no more than one finding for that check. Only checks relevant to the submitted Kubernetes resource kind are executed.

## 2. Prerequisites

- Python 3.10 or newer.
- A terminal (PowerShell, Windows Terminal, macOS Terminal, or Linux shell).
- Internet access only if AI remediation is to be enabled.
- No third-party Python packages are required by the local HTTP server and analyzer in this project.

To confirm Python is installed:

```bash
python3 --version
```

On Windows, if `python3` is not recognized, use:

```powershell
python --version
```

## 3. Extract and open the project

1. Extract the project ZIP archive to a working directory.
2. Open a terminal in the extracted `validating-webhook-project` folder (the folder containing `app/`, `examples/`, and `scripts/`).
3. Confirm the expected files are present:

```text
app/
  server.py
  webhook.py
  policy.py
  ai_remediation.py
  policies/
examples/
scripts/
k8s/
README.md
docs/
```

All commands below are run from this project root unless explicitly stated otherwise.

## 4. Check the Python source before starting

Compile all application and script files:

```bash
python3 -m compileall -q app scripts
```

On Windows, use `python -m compileall -q app scripts` if needed.

**Expected result:** the command exits without displaying a syntax error. A successful compile confirms Python can parse the source files; it does not by itself prove that the server or Kubernetes integration works.

## 5. Start the local server

In Terminal 1:

```bash
python3 -m app.server
```

Windows alternative:

```powershell
python -m app.server
```

**Expected startup message:**

```text
validating webhook listening on http://127.0.0.1:8080
```

The default host is `127.0.0.1` and the default port is `8080`. Keep this terminal running while you perform the checks in Terminal 2.

To use another port, set `WEBHOOK_PORT` before starting the server. For example, in PowerShell:

```powershell
$env:WEBHOOK_PORT="8090"
python -m app.server
```

## 6. Verify the health endpoint

In Terminal 2, run:

```bash
curl -i http://127.0.0.1:8080/healthz
```

**Expected result:** HTTP `200 OK` and a JSON response containing:

```json
{"status": "ok"}
```

If this request fails, confirm the server is still running and that the client is using the same host and port.

## 7. Verify a valid manifest is accepted

Run the bundled valid AdmissionReview sample:

```bash
python3 scripts/send_sample.py valid
```

Windows alternative:

```powershell
python scripts/send_sample.py valid
```

**Expected result:** the response is an AdmissionReview JSON object with `response.allowed` set to `true`.

This confirms that the sample request reached the server, was parsed, passed the relevant Pod policy checks, and received an admission response.

## 8. Verify an invalid manifest is rejected

Run the bundled invalid sample:

```bash
python3 scripts/send_sample.py invalid
```

**Expected result:** the response contains `response.allowed: false` and a `response.status.message` describing one or more failed policy groups. Findings should use identifiers such as `POD-03` or `POD-08`.

The invalid example intentionally violates multiple Pod guardrails. The analyzer groups related field failures, so the number of returned findings is not the same as the number of fields that are incorrect.

## 9. Verify report-only analysis mode

Run:

```bash
python3 scripts/send_sample.py analyze
```

**Expected result:** `response.allowed` is `true` because analysis mode does not enforce the policy decision. The response should also contain `response.auditAnnotations` with the key `demo.webhook/report`. The report includes the analyzer's actual `allowed` value and its `violations` list.

This distinction is intentional:

- `/validate` enforces the deterministic policy result.
- `/analyze` returns findings for inspection while allowing the AdmissionReview request.

## 10. Verify AI remediation mode (optional)

AI remediation is optional. The deterministic analyzer works without an AI API key.

Without an API key, run:

```bash
python3 scripts/send_sample.py remediate
```

**Expected result:** the response includes the analyzer report and an AI status of `not_configured`. This is a normal configuration response, not a failure of deterministic analysis.

To enable AI suggestions, configure an API key in the environment before starting the server. Do not put the key in source code or commit it to version control.

macOS/Linux:

```bash
export OPENAI_API_KEY="your-api-key"
python3 -m app.server
```

Windows PowerShell:

```powershell
$env:OPENAI_API_KEY="your-api-key"
python -m app.server
```

Then, from another terminal, run:

```bash
python3 scripts/send_sample.py remediate
```

**Expected result when configured successfully:** the response includes the deterministic `report` and an `ai_remediation` object with `status: generated` and advisory recommendations. The AI service requires network access and may return an `unavailable` status if the key, model, endpoint, quota, or network is incorrect. The endpoint still returns the deterministic analyzer report with HTTP 200 because AI is optional. AI output never changes the deterministic admission decision.

Optional configuration variables:

| Variable | Purpose | Default |
|---|---|---|
| `OPENAI_API_KEY` | Enables AI remediation | Not configured |
| `AI_MODEL` | Chat-completions model name | `gpt-4.1-mini` |
| `AI_API_BASE_URL` | API base URL | `https://api.openai.com/v1` |
| `AI_TIMEOUT_SECONDS` | AI request timeout | `20` |
| `ALLOWED_IMAGE_REGISTRIES` | Comma-separated allowed registries | `docker.io,ghcr.io,quay.io` |
| `WEBHOOK_HOST` | Local server bind address | `127.0.0.1` |
| `WEBHOOK_PORT` | Local server port | `8080` |

## 11. Endpoint summary

| Method | Endpoint | Purpose | Expected behavior |
|---|---|---|---|
| GET | `/healthz` | Health check | Returns HTTP 200 while the server is running. |
| POST | `/validate` | Enforcing admission | `response.allowed` reflects the deterministic policy decision. |
| POST | `/analyze` | Report-only analysis | Admission response is allowed and the policy report is attached as an audit annotation. |
| POST | `/remediate` | AI-assisted explanation | Returns the deterministic report and optional advisory AI recommendations. |

## 12. Working-status checklist

Use this checklist after setup. Mark each item only after observing its expected result.

| Check | Pass condition | Result |
|---|---|---|
| Python source compilation | `compileall` completes without syntax errors. | ☐ |
| Server startup | Startup message shows the expected host and port. | ☐ |
| Health endpoint | `/healthz` returns HTTP 200 and `status: ok`. | ☐ |
| Valid sample | `/validate` response has `response.allowed: true`. | ☐ |
| Invalid sample | `/validate` response has `response.allowed: false` and policy findings. | ☐ |
| Analysis mode | `/analyze` response is allowed and includes the audit report annotation. | ☐ |
| AI without key | `/remediate` returns `not_configured` while retaining the analyzer report. | ☐ |
| AI with key (optional) | `/remediate` returns `generated` recommendations. | ☐ |

### Overall interpretation

- **Local analyzer working:** compilation, server startup, health endpoint, valid sample, invalid sample, and analysis mode all pass.
- **AI integration working:** the optional AI-with-key check returns `generated`.
- **Kubernetes admission integration working:** this local guide alone does not prove a live Kubernetes API server can call the webhook. That requires a cluster, a reachable service, HTTPS/TLS certificates, a trusted webhook `caBundle`, and a live admission request.

Do not describe the Kubernetes webhook as production-ready based only on local HTTP checks.

## 13. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| `python3` command not found | Python command differs on the machine | Try `python --version` and use `python` in subsequent commands. |
| Port already in use | Another process is listening on port 8080 | Set `WEBHOOK_PORT` to an unused port and use that same port for the client. |
| Connection refused | Server is stopped or host/port mismatch | Restart the server and check `WEBHOOK_HOST`/`WEBHOOK_PORT`. |
| `404 not found` | Incorrect endpoint path | Use `/healthz`, `/validate`, `/analyze`, or `/remediate`. |
| Invalid sample unexpectedly allowed | Wrong project folder or stale server process | Stop the server, confirm the updated source is extracted, restart, and retry. |
| AI status is `not_configured` | `OPENAI_API_KEY` is not set in the server process environment | Set the key in the same terminal/session used to launch the server, then restart. |
| AI returns unavailable | Network, API key, model, quota, or endpoint issue | Check provider access and environment variables; `/remediate` still returns the deterministic report. |

## 14. Stop the server

Return to Terminal 1 and press `Ctrl+C`. The server should shut down cleanly.

## 15. Kubernetes deployment note

The `k8s/` directory contains demonstration Kubernetes manifests. The included webhook configuration is not sufficient for a production cluster without TLS certificate provisioning and a trusted `caBundle`. Complete the cluster-specific TLS and service-reachability setup before registering this webhook against a real Kubernetes API server.

## 16. Final verification record

Record the date, machine/OS, Python version, and results from Section 12 when sharing a demonstration or submitting the project. This keeps observed verification separate from assumptions. A local run should be described as locally verified; only a successful live cluster admission request should be described as Kubernetes-integrated verification.
