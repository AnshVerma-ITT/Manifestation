# Clean Code implementation guide — Chapters 1–10

This guide explains how the project structure and implementation are guided by Robert C. Martin's *Clean Code: A Handbook of Agile Software Craftsmanship*, Chapters 1–10. It describes the engineering choices made in this repository; it does not claim that the project is a complete implementation of every idea in the book.

## Chapter 1 — Clean Code

The central objective is to keep the code understandable, direct, and easier to change. The analyzer is divided into policy modules rather than combining HTTP handling, Kubernetes request parsing, and security decisions in one large routine. The project retains a narrow scope and documents what it does not inspect.

**Project examples:** `app/server.py`, `app/webhook.py`, `app/policy.py`, and `app/policies/`.

## Chapter 2 — Meaningful Names

Names should communicate intent without requiring the reader to decode abbreviations. The project uses names such as `allowed_image_registries`, `validate_container_resources`, `resource_identity`, and `admission_review`. The word *resource* refers to the Kubernetes object, while *AdmissionReview* refers to the Kubernetes request envelope.

**Project examples:** `app/config.py`, `app/policy.py`, `app/webhook.py`, and `app/policies/`.

## Chapter 3 — Functions

Functions are kept focused on one validation or transformation task. Pod validation delegates to smaller functions for labels, host isolation, volume checks, service-account token mounting, seccomp configuration, container identity, security settings, resources, images, environment variables, probes, and ports. NetworkPolicy and RBAC checks follow the same focused-function approach.

**Project examples:** `app/policies/pod.py`, `app/policies/network_policy.py`, and `app/policies/rbac.py`.

## Chapter 4 — Comments

Comments should add context that is not obvious from the code. Module and function docstrings explain responsibilities and important boundaries. Policy messages describe the condition that must be corrected. Comments are not used as a substitute for clear naming or readable control flow.

**Project examples:** module docstrings and the AI safety boundary in `app/ai_remediation.py`.

## Chapter 5 — Formatting

Consistent formatting makes the structure visible. The Python modules use consistent indentation, grouped imports, whitespace between logical sections, and focused files. Long operations are split into named helpers where doing so improves readability.

**Project examples:** all modules under `app/`.

## Chapter 6 — Objects and Data Structures

Related data and behavior are grouped behind small abstractions:

- `PolicySettings` stores immutable analyzer configuration.
- `PolicyReport` represents a policy decision and its findings.
- `PolicyEngine` routes a resource to its validator.
- `AdmissionWebhook` handles the AdmissionReview contract.

The project avoids creating classes for every small policy operation. Simple validators remain functions where a class would add ceremony without improving cohesion.

**Project examples:** `app/config.py`, `app/policy.py`, and `app/webhook.py`.

## Chapter 7 — Error Handling

Invalid client requests are represented by `AdmissionRequestError` and translated at the HTTP boundary into a clear client error. AI provider failures use `AIServiceError` and are isolated to the optional remediation endpoint. An unavailable AI provider does not change the policy result and does not prevent `/validate` or `/analyze` from being used.

**Project examples:** `app/errors.py`, `app/ai_remediation.py`, `app/webhook.py`, and `app/server.py`.

## Chapter 8 — Boundaries

The application keeps external interfaces at the edges:

- `server.py` knows about HTTP.
- `webhook.py` knows about the AdmissionReview request and response format.
- `policy.py` knows how to route resource kinds to validators.
- `policies/` contains deterministic validation rules.
- `ai_remediation.py` knows about the external chat-completions API.
- `config.py` owns environment-based policy configuration.

The deterministic policy engine does not depend on the AI provider. This boundary ensures that an AI outage cannot change admission decisions.

## Chapter 9 — Unit Tests: intentionally excluded from this deliverable

Chapter 9 of *Clean Code* focuses on unit tests and the qualities that make tests readable, independent, and useful. The user requested removal of the testing part from this project, so the `tests/` directory and automated test suite have been removed. No test-run instructions or test files are included in this version.

This is a deliverable-scope decision, not a statement that tests are unnecessary. The principles in the chapter remain relevant to future maintenance: verification should be behavior-focused, readable, repeatable, and independent. The project should regain an automated test suite before being treated as production-ready.

## Chapter 10 — Classes

Each class has a focused responsibility and a clear reason to change.

| Class | Responsibility |
|---|---|
| `PolicySettings` | Hold immutable policy configuration. |
| `PolicyReport` | Represent one policy evaluation result. |
| `PolicyEngine` | Route a resource to the appropriate validator and create a report. |
| `AdmissionWebhook` | Validate AdmissionReview input and build the Kubernetes response. |
| `WebhookRequestHandler` | Adapt HTTP requests and responses. |
| `AIServiceError` | Represent failures at the optional AI-provider boundary. |

The AI request itself remains a focused function because it does not need mutable object state.

## Execution flow through the code

1. `app/server.py` receives an HTTP request.
2. `app/webhook.py` validates and unwraps the AdmissionReview.
3. `app/policy.py` identifies the resource and selects a validator.
4. A module in `app/policies/` returns deterministic finding messages.
5. `PolicyReport` shapes the analyzer result.
6. `/validate` maps the result to Kubernetes admission; `/analyze` attaches it as an audit annotation; `/remediate` passes only the finding summary to `app/ai_remediation.py`.
7. AI recommendations are returned separately and never modify the policy decision.

## Suggested reading order

Read `app/server.py` only to understand the HTTP entry point, then follow `app/webhook.py`, `app/policy.py`, the relevant validator under `app/policies/`, and finally `app/ai_remediation.py` when studying AI-assisted guidance. This follows the runtime flow and avoids jumping between unrelated modules.
