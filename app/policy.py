"""Policy orchestration for supported Kubernetes admission objects."""

from dataclasses import dataclass
from typing import Any, Callable, Optional

from app.config import PolicySettings
from app.policies.common import resource_identity
from app.policies.network_policy import validate_network_policy
from app.policies.pod import validate_pod
from app.policies.rbac import validate_binding, validate_role


@dataclass(frozen=True)
class PolicyReport:
    """Immutable result returned by a policy evaluation."""

    allowed: bool
    kind: str
    name: str
    violations: tuple[str, ...]
    accepted_message: str = "Accepted by demo policy."

    @property
    def message(self) -> str:
        if self.allowed:
            return self.accepted_message
        return "; ".join(self.violations)

    def to_dict(self) -> dict[str, Any]:
        """Convert the internal report to the public JSON-compatible shape."""
        return {
            "allowed": self.allowed,
            "kind": self.kind,
            "name": self.name,
            "violations": list(self.violations),
            "message": self.message,
        }


class PolicyEngine:
    """Route each supported resource to its focused policy validator."""

    def __init__(self, settings: Optional[PolicySettings] = None) -> None:
        self._settings = settings or PolicySettings.from_environment()

    def analyze(self, resource: object) -> dict[str, Any]:
        """Evaluate a Kubernetes resource and return a stable report."""
        if not isinstance(resource, dict):
            return self._build_report(
                "Unknown",
                "<unnamed>",
                ["admission object must be a JSON object"],
            )

        kind, api_version, name = resource_identity(resource)
        validator = self._find_validator(kind, api_version)
        if validator is None:
            return self._build_report(
                kind,
                name,
                [],
                accepted_message="Object kind is outside this demo policy.",
            )

        violations = validator(resource)
        return self._build_report(kind, name, violations)

    def _find_validator(
        self, kind: str, api_version: str
    ) -> Optional[Callable[[dict[str, Any]], list[str]]]:
        if kind == "Pod":
            return lambda resource: validate_pod(resource, self._settings)

        if kind == "NetworkPolicy" and api_version.startswith("networking.k8s.io/"):
            return validate_network_policy

        if (
            kind in ("Role", "ClusterRole")
            and api_version.startswith("rbac.authorization.k8s.io/")
        ):
            return validate_role

        if (
            kind in ("RoleBinding", "ClusterRoleBinding")
            and api_version.startswith("rbac.authorization.k8s.io/")
        ):
            return validate_binding

        return None

    @staticmethod
    def _build_report(
        kind: str,
        name: str,
        violations: list[str],
        accepted_message: str = "Accepted by demo policy.",
    ) -> dict[str, Any]:
        report = PolicyReport(
            allowed=not violations,
            kind=kind,
            name=name,
            violations=tuple(violations),
            accepted_message=accepted_message,
        )
        return report.to_dict()


_DEFAULT_POLICY_ENGINE = PolicyEngine()


def analyze_object(resource: object) -> dict[str, Any]:
    """Backward-compatible public entry point for policy evaluation."""
    return _DEFAULT_POLICY_ENGINE.analyze(resource)
