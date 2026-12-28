"""Validation rules for Kubernetes NetworkPolicy resources."""

from typing import Any

from app.policies.common import is_object


SUPPORTED_POLICY_TYPES = frozenset({"Ingress", "Egress"})


def validate_network_policy(network_policy: dict[str, Any]) -> list[str]:
    """Run one grouped NetworkPolicy check and return at most one finding."""
    details: list[str] = []
    policy_spec = network_policy.get("spec")
    if not is_object(policy_spec):
        details.append("spec must be an object")
    else:
        _validate_pod_selector(policy_spec, details)
        policy_types = _validate_policy_types(policy_spec, details)
        _validate_direction_rules(policy_spec, policy_types, details)
    return ["NET-14 NetworkPolicy selector, direction, and rule structure failed: " + "; ".join(details)] if details else []


def _validate_pod_selector(policy_spec: dict[str, Any], violations: list[str]) -> None:
    if not is_object(policy_spec.get("podSelector")):
        violations.append("NetworkPolicy spec.podSelector must be an object")


def _validate_policy_types(
    policy_spec: dict[str, Any], violations: list[str]
) -> list[str]:
    policy_types = policy_spec.get("policyTypes")
    if (
        not isinstance(policy_types, list)
        or not policy_types
        or any(
            not isinstance(policy_type, str) or policy_type not in SUPPORTED_POLICY_TYPES
            for policy_type in policy_types
        )
    ):
        violations.append("NetworkPolicy spec.policyTypes must contain Ingress and/or Egress")
        return []
    return policy_types


def _validate_direction_rules(
    policy_spec: dict[str, Any], policy_types: list[str], violations: list[str]
) -> None:
    for policy_type, rule_field in (("Ingress", "ingress"), ("Egress", "egress")):
        if policy_type in policy_types and rule_field not in policy_spec:
            violations.append(
                f"NetworkPolicy must explicitly define {rule_field} rules "
                f"(use [] to deny all {rule_field})"
            )
