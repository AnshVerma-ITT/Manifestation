# Security policy reference — 15 grouped checks

This document describes the 15 named deterministic checks implemented by the analyzer. Each check groups related field-level conditions and emits at most one finding for a resource. The number 15 is the number of policy groups, not the number of individual fields inspected.

## Pod checks (POD-01 to POD-13)

| ID | Check | Conditions evaluated |
|---|---|---|
| POD-01 | Application label | `metadata.labels.app` exists and is non-empty. |
| POD-02 | Pod specification | `spec` is an object. |
| POD-03 | Host namespace isolation | `hostPID`, `hostNetwork`, and `hostIPC` are not `true`. |
| POD-04 | HostPath volumes | `volumes` is a list of objects and no volume uses `hostPath`. |
| POD-05 | Service-account token mounting | `automountServiceAccountToken` is not explicitly `true`. |
| POD-06 | Seccomp profile | Pod security context has `seccompProfile.type` set to `RuntimeDefault` or `Localhost`. |
| POD-07 | Container inventory and identity | Regular containers exist; regular/init container collections and entries are valid; each container has a non-empty name. |
| POD-08 | Container security and capabilities | `runAsNonRoot=true`, `privileged=false`, `allowPrivilegeEscalation=false`, `readOnlyRootFilesystem=true`; drop `ALL`; add no capabilities; do not use `procMount=Unmasked`. |
| POD-09 | Resource configuration | Both CPU and memory are present under `resources.requests` and `resources.limits`. |
| POD-10 | Image registry and version | Image is present; registry is allowlisted; image has an explicit tag or digest; `latest` is rejected. |
| POD-11 | Sensitive environment variables | Variables with names resembling passwords, tokens, secrets, API/private keys, or credentials use a valid `valueFrom.secretKeyRef`. |
| POD-12 | Health probes | Regular containers define non-empty `livenessProbe` and `readinessProbe` objects. |
| POD-13 | Container ports | `ports` is a list of objects and no port sets a non-zero `hostPort`. |

## NetworkPolicy check (NET-14)

The grouped NetworkPolicy check validates that:

- `spec` is an object.
- `spec.podSelector` is an object.
- `policyTypes` is a non-empty list containing only `Ingress` and/or `Egress`.
- A declared Ingress direction has an `ingress` field; a declared Egress direction has an `egress` field. An empty list is valid and means deny all for that direction.

This check does not calculate whether every Pod is covered or whether individual allow rules are sufficiently restrictive.

## RBAC check (RBAC-15)

The grouped RBAC check is applied to Role, ClusterRole, RoleBinding, and ClusterRoleBinding resources.

For Role and ClusterRole, it validates a non-empty rules list, object-shaped rule entries, non-empty `verbs`, `apiGroups`, and `resources` lists, and the absence of wildcard `*` permissions (including `resourceNames`).

For RoleBinding and ClusterRoleBinding, it validates a non-empty subjects list containing objects, a non-empty `roleRef.name`, and rejects a direct reference to `cluster-admin`.

This is not a complete effective-permissions or privilege-escalation analysis.

## Configuration

Default allowed image registries are `docker.io`, `ghcr.io`, and `quay.io`. Override them at runtime:

```bash
ALLOWED_IMAGE_REGISTRIES=docker.io,ghcr.io,registry.example.com python3 -m app.server
```

Images without an explicit registry are treated as Docker Hub (`docker.io`).

## AI remediation

`/remediate` first runs deterministic analysis. When `OPENAI_API_KEY` is configured and findings exist, only resource kind, resource name, and finding messages are sent to the configured AI-compatible chat-completions endpoint. The full manifest is not sent by this implementation. AI output is advisory and never changes the admission decision.

## Scope and limitations

- Dedicated validators exist for Pod, NetworkPolicy, Role, ClusterRole, RoleBinding, and ClusterRoleBinding.
- Unsupported kinds are allowed by this demo policy.
- Ephemeral containers are not checked.
- Image package CVEs, signatures, provenance, SBOMs, and runtime behavior are not scanned.
- Sensitive environment-variable detection is heuristic and name-based.
- Resource quantity strings are checked for presence, not syntax or operational suitability.
- Full RBAC effective permissions and cluster-wide NetworkPolicy coverage are not calculated.
- Production admission webhook use requires HTTPS/TLS and a trusted `caBundle`; the included manifests are demonstration manifests and are not production-ready.
