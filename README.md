# Kubernetes Security Validating Admission Webhook

A policy-driven Kubernetes admission webhook that inspects incoming workload and access-control resources, reports configuration weaknesses, and can request AI-generated remediation guidance for the findings.

The project is designed as a focused, understandable security guardrail. Its local policy engine makes deterministic allow/deny decisions. The optional AI layer explains those findings and proposes ways to address them; it does **not** make admission decisions, edit manifests, or replace the policy engine.

> **Project status:** This repository is an educational and development-oriented webhook implementation. The included Kubernetes registration manifest is not production-ready because it does not configure webhook TLS and a trusted CA bundle. Review the deployment and security notes before connecting it to a real cluster.

## Contents

- [1. Problem statement](#1-problem-statement)
- [2. Goals and design principles](#2-goals-and-design-principles)
- [3. Capabilities at a glance](#3-capabilities-at-a-glance)
- [4. Architecture](#4-architecture)
- [5. End-to-end request flow](#5-end-to-end-request-flow)
- [6. Analyzer policy catalogue](#6-analyzer-policy-catalogue)
- [7. AI-assisted remediation](#7-ai-assisted-remediation)
- [8. API reference](#8-api-reference)
- [9. Installation and local execution](#9-installation-and-local-execution)
- [10. Configuration](#10-configuration)
- [11. Docker execution](#11-docker-execution)
- [12. Kubernetes deployment outline](#12-kubernetes-deployment-outline)
- [13. Repository structure](#13-repository-structure)
- [14. Clean Code alignment](#14-clean-code-alignment)
- [15. Security, privacy, and operational considerations](#15-security-privacy-and-operational-considerations)
- [16. Current limitations and future extensions](#16-current-limitations-and-future-extensions)

## 1. Problem statement

Kubernetes accepts resource definitions that may be syntactically valid while still introducing avoidable security and operational risks. Examples include privileged containers, mutable image references, missing resource boundaries, host namespace sharing, broad RBAC permissions, and workloads without health probes.

If these configurations are discovered only after deployment, teams may need to troubleshoot a running workload or correct a security exposure after it has already entered the cluster. A validating admission webhook provides an earlier control point: Kubernetes sends selected resource create and update requests to the webhook before persisting them.

This project evaluates those requests against a collection of explicit policies. It returns a Kubernetes AdmissionReview response for enforcement, a report-only response for inspection, and optional AI-assisted guidance to help a developer understand and remediate reported findings.

## 2. Goals and design principles

### Primary goals

1. Inspect selected Kubernetes resources at admission time.
2. Apply deterministic security and configuration policies.
3. Return clear, actionable finding messages.
4. Keep Pod, NetworkPolicy, RBAC, HTTP, and AdmissionReview responsibilities separated.
5. Offer optional AI explanations without making AI a trusted enforcement component.
6. Keep the core analyzer runnable with Python's standard library and no mandatory third-party Python packages.

### Non-goals

This project is not a complete Kubernetes compliance platform, image vulnerability scanner, runtime threat detector, cluster inventory engine, or replacement for Kubernetes-native authorization and Pod Security controls. It does not currently inspect every Kubernetes resource kind.

## 3. Capabilities at a glance

| Capability | Description |
|---|---|
| Admission enforcement | `/validate` returns the policy decision in an AdmissionReview response. |
| Report-only analysis | `/analyze` returns findings in an audit annotation while allowing the request. |
| AI remediation | `/remediate` submits the analyzer's finding messages to a configured AI API and returns advisory guidance. |
| Pod security | Checks identity, privilege, capabilities, resource configuration, image references, secrets, probes, host access, and related settings. |
| NetworkPolicy structure | Checks selectors, policy directions, and explicit direction rules. |
| RBAC guardrails | Checks rule structure, wildcard permissions, subjects, role references, and direct `cluster-admin` bindings. |
| Configurable image trust | Supports an environment-based image registry allowlist. |
| Bounded HTTP input | Rejects empty, malformed, incomplete, or oversized request bodies. |
| Lightweight runtime | Uses Python standard-library HTTP and JSON components. |

## 4. Architecture

The implementation is divided into layers so that policy logic does not depend on HTTP transport details.

```text
Kubernetes API Server / Developer Client
                 |
                 | AdmissionReview JSON
                 v
          app/server.py
          HTTP boundary
          /validate /analyze /remediate
                 |
                 v
          app/webhook.py
          AdmissionReview boundary
          request validation + response mapping
                 |
                 v
           app/policy.py
            PolicyEngine
          resource-kind routing
                 |
       +---------+----------+
       |         |          |
       v         v          v
   policies/  policies/  policies/
      pod    network_policy   rbac
       |
       +----> policies/image.py
                 |
                 v
          Policy report
          allowed + findings
                 |
        +--------+---------+
        |                  |
        v                  v
   /validate,/analyze   /remediate
                           |
                           v
                  app/ai_remediation.py
                  Optional AI provider
                           |
                           v
                  Advisory recommendations
```

### Layer responsibilities

- **HTTP layer (`app/server.py`):** Reads bounded request bodies, routes paths, and writes JSON HTTP responses. It does not contain Kubernetes policy rules.
- **Admission layer (`app/webhook.py`):** Validates the AdmissionReview envelope, extracts the resource and UID, and creates the response expected by Kubernetes.
- **Policy orchestration (`app/policy.py`):** Identifies the resource kind and API version, selects a validator, and creates a consistent policy report.
- **Policy modules (`app/policies/`):** Contain small, resource-focused validation functions.
- **AI boundary (`app/ai_remediation.py`):** Sends only the resource kind, resource name, and finding messages to an OpenAI-compatible chat-completions endpoint. It does not receive the full manifest.
- **Configuration (`app/config.py`):** Holds immutable policy settings, including the allowed image registries.

## 5. End-to-end request flow

1. A Kubernetes API request creates or updates a resource covered by the webhook registration.
2. Kubernetes sends an `AdmissionReview` object to the configured webhook service.
3. The HTTP server reads the request body and checks that it is within the configured 1 MiB request limit.
4. The AdmissionReview handler verifies the request envelope, UID, and resource object.
5. `PolicyEngine` reads the resource kind and API version and routes it to the matching validator.
6. The validator evaluates the applicable rules and collects every finding it can identify.
7. The policy engine creates a report containing `allowed`, `kind`, `name`, `violations`, and `message`.
8. In **validation mode**, the report's `allowed` value becomes the AdmissionReview decision. Findings therefore block admission when the policy engine rejects the object.
9. In **analysis mode**, the request is allowed and the report is attached as an audit annotation. This mode is intended for inspection and does not enforce the policy result.
10. In **remediation mode**, the same deterministic analysis is performed first. If AI is configured, only the finding summary is sent to the AI provider. The response contains the original report and separate advisory recommendations.
11. A developer reviews the suggestions, adjusts the manifest, and submits the updated resource for another admission evaluation.

**Important separation:** The AI layer runs after policy evaluation. It cannot turn a rejected object into an accepted one, and it cannot modify the AdmissionReview decision.

## 6. Analyzer policy catalogue

The analyzer now contains **exactly 15 grouped policy checks**. A grouped check can inspect several related Kubernetes fields but produces no more than one finding for that check. This keeps the report concise while retaining meaningful coverage.

| ID | Resource | Check | What is evaluated |
|---|---|---|---|
| POD-01 | Pod | Application label | `metadata.labels.app` must be present and non-empty. |
| POD-02 | Pod | Pod specification | `spec` must be a JSON object. |
| POD-03 | Pod | Host namespace isolation | `hostPID`, `hostNetwork`, and `hostIPC` must not be `true`. |
| POD-04 | Pod | HostPath volumes | Volumes must be well-formed and must not use `hostPath`. |
| POD-05 | Pod | Service-account token mounting | Automatic service-account token mounting must not be explicitly enabled. |
| POD-06 | Pod | Seccomp profile | Pod security context must specify `RuntimeDefault` or `Localhost`. |
| POD-07 | Pod | Container inventory and identity | Regular containers must exist; regular/init container lists, entries, and names must be valid. |
| POD-08 | Pod | Container security and capabilities | Containers must run non-root, disable privileged mode and privilege escalation, use a read-only root filesystem, drop `ALL` capabilities, and add none. `procMount: Unmasked` is prohibited. |
| POD-09 | Pod | Resource configuration | CPU and memory requests and limits must all be present. |
| POD-10 | Pod | Image registry and version | Images must be present, use an allowlisted registry, and specify a tag or digest other than `latest`. |
| POD-11 | Pod | Sensitive environment variables | Sensitive-looking variables must reference a Kubernetes Secret using `valueFrom.secretKeyRef`. |
| POD-12 | Pod | Health probes | Regular containers must define non-empty liveness and readiness probes. |
| POD-13 | Pod | Container ports | Port entries must be valid objects and must not configure a non-zero `hostPort`. |
| NET-14 | NetworkPolicy | Selector, direction, and rules | `spec`, `podSelector`, `policyTypes`, and the corresponding ingress/egress fields must be structurally valid. |
| RBAC-15 | Role, ClusterRole, RoleBinding, ClusterRoleBinding | Least-privilege RBAC | Role rules must be structured and avoid wildcard permissions; bindings must have valid subjects and role references and must not directly grant `cluster-admin`. |

**Counting rule:** these are 15 named policy checks, not 15 individual Kubernetes fields. The Pod validator emits at most one finding per POD check, and the NetworkPolicy and RBAC validators each emit at most one grouped finding. Therefore a single supported resource can produce fewer than 15 findings; the project does not run all 15 checks against every resource kind.

The Pod validator applies container security, resource, image, environment, and port checks to regular containers and init containers. Liveness and readiness probe checks apply to regular containers. Ephemeral containers are outside the current scope.

These checks are a focused baseline, not a Kubernetes security certification. A finding means the resource does not satisfy a configured rule; it does not automatically prove exploitability. A clean report means only that the implemented checks passed.

For implementation details and limitations, see [`docs/security-policies.md`](docs/security-policies.md). For the complete local setup and verification walkthrough, see [`docs/SETUP_AND_VERIFICATION.md`](docs/SETUP_AND_VERIFICATION.md).

## 7. AI-assisted remediation

### Purpose

Security findings are more useful when developers understand both the reason for a rule and the steps needed to correct the manifest. The AI integration provides a natural-language explanation and remediation suggestions for the deterministic findings produced by the analyzer.

### How it works

1. The `/remediate` endpoint runs the same local policy engine used by `/analyze`.
2. If there are no findings, the service returns `not_needed` and does not call the AI provider.
3. If findings exist and `OPENAI_API_KEY` is configured, the AI module sends the resource kind, resource name, and finding messages to the configured chat-completions API.
4. The AI is instructed to explain what each finding means, why it matters, and how to remediate it, with a safe YAML example where useful.
5. The endpoint returns the original analyzer report and a separate `ai_remediation` object.
6. A developer reviews and applies any suitable changes manually.

### Example request

Use the invalid AdmissionReview sample:

```bash
python3 scripts/send_sample.py remediate
```

Or send it directly:

```bash
curl -X POST http://127.0.0.1:8080/remediate \
  -H 'Content-Type: application/json' \
  --data-binary @examples/invalid-pod.json
```

### Example response shape

```json
{
  "report": {
    "allowed": false,
    "kind": "Pod",
    "name": "bad-pod",
    "violations": ["..."],
    "message": "..."
  },
  "ai_remediation": {
    "status": "generated",
    "model": "gpt-4.1-mini",
    "recommendations": "...",
    "advisory_only": true
  }
}
```

If the key is not configured, the endpoint still returns the analyzer report and a clear `not_configured` status with no recommendations. If the AI provider is unavailable, the endpoint returns HTTP 200 with the deterministic analyzer report and `ai_remediation.status: unavailable`. AI is optional, so a provider outage does not discard a successful policy analysis.

### AI safety boundary

- AI output is advisory and may be incomplete or incorrect.
- AI output never changes `allowed` or the webhook's admission decision.
- The full Kubernetes manifest is not sent to the AI provider by this integration; only resource identity and finding strings are sent.
- Do not place secrets, credentials, or sensitive infrastructure details in finding messages.
- Review every suggested YAML change against application requirements and Kubernetes documentation before applying it.

## 8. API reference

The server listens on `127.0.0.1:8080` by default.

| Method | Path | Purpose | Behavior |
|---|---|---|---|
| GET | `/healthz` | Health check | Returns `{"status":"ok"}` when the HTTP process is running. |
| POST | `/validate` | Admission enforcement | Returns an AdmissionReview response whose `allowed` value follows the analyzer result. |
| POST | `/analyze` | Report-only analysis | Returns an AdmissionReview response with `allowed: true` and the policy report in `auditAnnotations`. |
| POST | `/remediate` | AI remediation | Returns the policy report and optional AI recommendations in a regular JSON response. |

`/validate` and `/analyze` expect a Kubernetes `AdmissionReview` JSON body. `/remediate` accepts the same shape. Unsupported resource kinds are currently allowed with a message indicating that they are outside this demo's policy scope.

## 9. Installation and local execution

### Prerequisites

- Python 3.9 or newer.
- A terminal with access to the project directory.
- Docker and Kubernetes are optional for local execution.
- An AI API key is optional and is required only for generated AI recommendations.

### Step 1 — Get the project

Extract the project archive and open a terminal in the `validating-webhook-project` directory.

### Step 2 — Check the environment

```bash
python3 scripts/check_environment.py
```

This command reports the Python version and availability of optional tools such as Docker, kubectl, kind, minikube, and OpenSSL.

### Step 3 — Start the server

```bash
python3 -m app.server
```

Expected startup message:

```text
validating webhook listening on http://127.0.0.1:8080
```

### Step 4 — Inspect the health endpoint

```bash
curl http://127.0.0.1:8080/healthz
```

### Step 5 — Send sample AdmissionReview objects

In a second terminal:

```bash
python3 scripts/send_sample.py valid
python3 scripts/send_sample.py invalid
python3 scripts/send_sample.py analyze
```

The `valid` and `invalid` commands call `/validate`; the `analyze` command calls `/analyze`. To request AI remediation, configure the AI environment variables and run `python3 scripts/send_sample.py remediate`.

## 10. Configuration

| Variable | Default | Description |
|---|---|---|
| `WEBHOOK_HOST` | `127.0.0.1` | Address on which the HTTP server listens. Use an appropriate interface when running inside a container. |
| `WEBHOOK_PORT` | `8080` | HTTP server port. |
| `ALLOWED_IMAGE_REGISTRIES` | `docker.io,ghcr.io,quay.io` | Comma-separated image registry allowlist. |
| `OPENAI_API_KEY` | Not set | API key for enabling AI remediation. Keep it secret and do not commit it. |
| `AI_MODEL` | `gpt-4.1-mini` | Model name accepted by the configured chat-completions provider. |
| `AI_API_BASE_URL` | `https://api.openai.com/v1` | API base URL; supports compatible providers exposing `/chat/completions`. |
| `AI_TIMEOUT_SECONDS` | `20` | Request timeout for the AI call. |

Example:

```bash
export ALLOWED_IMAGE_REGISTRIES="docker.io,ghcr.io,registry.example.com"
export WEBHOOK_HOST="127.0.0.1"
export WEBHOOK_PORT="8080"
export OPENAI_API_KEY="your-api-key"
export AI_MODEL="gpt-4.1-mini"
python3 -m app.server
```

Do not paste a real API key into source code, README files, shell history shared with others, or version control. Prefer a secret manager or a protected environment injection mechanism for deployments.

## 11. Docker execution

Build the image from the project root:

```bash
docker build -t validating-webhook:local .
```

Run the service:

```bash
docker run --rm -p 8080:8080 \
  -e WEBHOOK_HOST=0.0.0.0 \
  -e WEBHOOK_PORT=8080 \
  validating-webhook:local
```

To enable AI remediation, inject `OPENAI_API_KEY` securely at runtime. Do not bake credentials into the Docker image.

## 12. Kubernetes deployment outline

The `k8s/` directory contains a namespace, Deployment, Service, and a sample `ValidatingWebhookConfiguration`.

Apply the workload resources:

```bash
kubectl apply -f k8s/00-namespace.yaml
kubectl apply -f k8s/10-deployment.yaml -f k8s/20-service.yaml
```

The image reference in the Deployment must be changed to an image available to the target cluster. The sample manifest exposes the service over HTTP for demonstration. A real Kubernetes admission webhook requires HTTPS with a certificate trusted by the API server and a correctly populated `caBundle` in the webhook client configuration.

**Do not apply `k8s/30-validating-webhook-configuration.yaml` to a production cluster as-is.** Before registering the webhook, configure TLS, certificate rotation, a trusted CA bundle, network restrictions, authentication/authorization as appropriate, availability, monitoring, and a deliberately selected `failurePolicy`. The sample uses `failurePolicy: Ignore`, which can allow requests when the webhook is unavailable; this is a fail-open behavior and may not meet the cluster's security requirements.

## 13. Repository structure

```text
validating-webhook-project/
├── app/
│   ├── __init__.py
│   ├── ai_remediation.py       # optional AI explanation and remediation client
│   ├── config.py               # immutable policy configuration
│   ├── errors.py               # application-specific request errors
│   ├── policy.py               # policy report and resource routing
│   ├── server.py               # HTTP endpoints and request boundaries
│   ├── webhook.py              # AdmissionReview request/response handling
│   └── policies/
│       ├── __init__.py
│       ├── common.py           # shared data-shape helpers
│       ├── image.py            # image registry and pinning checks
│       ├── network_policy.py   # NetworkPolicy checks
│       ├── pod.py              # Pod and container checks
│       └── rbac.py             # Role and binding checks
├── docs/
│   ├── clean-code-refactoring.md
│   ├── SETUP_AND_VERIFICATION.md
│   ├── SETUP_AND_VERIFICATION.docx
│   └── security-policies.md
├── examples/
│   ├── invalid-pod.json
│   └── valid-pod.json
├── k8s/
│   ├── 00-namespace.yaml
│   ├── 10-deployment.yaml
│   ├── 20-service.yaml
│   └── 30-validating-webhook-configuration.yaml
├── scripts/
│   ├── check_environment.py
│   └── send_sample.py
├── .dockerignore
└── Dockerfile
```

## 14. Clean Code alignment

The code organization is guided by the first ten chapters of Robert C. Martin's *Clean Code: A Handbook of Agile Software Craftsmanship* (the project documentation refers to the supplied book reference as Chapters 1–10). The intention is to apply the principles where they fit the project rather than add abstractions for appearance.

- **Meaningful names:** Functions and variables describe their purpose, such as `validate_container_resources`, `allowed_image_registries`, and `admission_review`.
- **Small, focused functions:** Pod, NetworkPolicy, and RBAC rules are separated into specific validation functions.
- **Clear comments:** Comments and docstrings explain contracts and boundaries instead of narrating obvious statements.
- **Consistent formatting:** Modules use consistent formatting and logical grouping.
- **Objects and data structures:** `PolicySettings` and `PolicyReport` encapsulate related data and behavior.
- **Error handling:** Invalid requests use `AdmissionRequestError`; AI provider failures are isolated as `AIServiceError` and do not affect normal admission analysis.
- **Boundaries:** HTTP, AdmissionReview handling, policy routing, validators, and the external AI provider are kept in separate modules.
- **Classes with clear responsibilities:** `PolicyEngine`, `AdmissionWebhook`, `PolicySettings`, and `PolicyReport` each have a defined reason to change.

**Chapter 9 note:** Chapter 9 of the book focuses on unit tests. The test suite and test directory have intentionally been removed because this project version was requested without its testing part. This is a scope decision, not a claim that tests are unimportant. The chapter's emphasis on readable, focused, behavior-oriented verification remains a useful future engineering practice, but no automated test suite is included in this deliverable.

For a chapter-by-chapter explanation and code mapping, see [`docs/clean-code-refactoring.md`](docs/clean-code-refactoring.md).

## 15. Security, privacy, and operational considerations

- The analyzer makes decisions from the submitted object only; it does not query the live cluster.
- AI recommendations are untrusted suggestions and must be reviewed before use.
- Only finding summaries and resource identity are sent to the AI provider; the complete manifest is not sent by this implementation.
- Keep API credentials outside source control and inject them securely.
- The HTTP server is a demonstration transport and does not implement production TLS or authentication.
- Admission webhook availability and `failurePolicy` directly affect cluster admission behavior.
- The 1 MiB request limit protects this simple server from unexpectedly large request bodies; adjust only with a clear operational reason.
- Review policy strictness against application requirements. For example, some workloads may legitimately need service-account access or additional Linux capabilities.

## 16. Current limitations and future extensions

### Current limitations

- Pod, NetworkPolicy, Role, ClusterRole, RoleBinding, and ClusterRoleBinding are the only resource types with dedicated validators.
- Unsupported resource kinds are allowed by this demo policy.
- Ephemeral containers are not currently inspected.
- Sensitive environment-variable detection is name-based and heuristic; it cannot detect every secret in arbitrary strings, ConfigMaps, mounted files, or application code.
- Registry allowlisting and tag/digest checks do not scan image contents, verify signatures, or inspect provenance and SBOMs.
- NetworkPolicy validation checks structure and declared directions, not whether all workloads are covered or whether the rules meet a particular threat model.
- RBAC checks are basic guardrails; they do not calculate effective permissions across the live cluster or detect every privilege-escalation path.
- Resource quantity strings are checked for presence, not Kubernetes quantity syntax or operational suitability.
- The sample Kubernetes webhook configuration is not production-ready until TLS and CA trust are configured.

### Potential future extensions

- Add validators for Deployments, StatefulSets, DaemonSets, Jobs, and CronJobs by safely evaluating their Pod templates.
- Add policy identifiers, severity levels, and structured remediation metadata to findings.
- Add Kubernetes schema validation and resource quantity parsing.
- Add image signature, provenance, and vulnerability integrations through dedicated trusted scanners.
- Add cluster-aware checks for NetworkPolicy coverage and effective RBAC permissions.
- Add structured logs, metrics, tracing, and production-grade TLS configuration.
- Add an approval workflow for AI-generated patch proposals while keeping human review and deterministic policy enforcement separate.

---

**Project  principle:** deterministic policies identify what violates the configured guardrails; AI helps explain how a developer may fix those findings; the developer remains responsible for reviewing and applying changes.
