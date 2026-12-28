"""Validation rules for Kubernetes RBAC resources."""

from typing import Any

from app.policies.common import is_non_empty, is_object


ROLE_RULE_FIELDS = ("verbs", "apiGroups", "resources")


def validate_role(role: dict[str, Any]) -> list[str]:
    """Run the single grouped RBAC least-privilege check for a role."""
    details: list[str] = []
    rules = role.get("rules", [])
    if not isinstance(rules, list) or not rules:
        details.append("Role/ClusterRole must define at least one rule")
        return ["RBAC-15 least-privilege role and binding configuration failed: " + "; ".join(details)]

    for rule_index, rule in enumerate(rules):
        if not is_object(rule):
            details.append(f"rules[{rule_index}] must be an object")
            continue
        _validate_rule_fields(rule, rule_index, details)
        _reject_wildcard(rule.get("resourceNames", []), f"rules[{rule_index}].resourceNames", details)

    return ["RBAC-15 least-privilege role and binding configuration failed: " + "; ".join(details)] if details else []


def _validate_rule_fields(
    rule: dict[str, Any], rule_index: int, violations: list[str]
) -> None:
    for field_name in ROLE_RULE_FIELDS:
        values = rule.get(field_name, [])
        if not isinstance(values, list) or not values:
            violations.append(
                f"RBAC rules[{rule_index}].{field_name} must be a non-empty list"
            )
            continue
        _reject_wildcard(values, f"rules[{rule_index}].{field_name}", violations)


def _reject_wildcard(values: Any, field_name: str, violations: list[str]) -> None:
    if isinstance(values, list) and "*" in values:
        violations.append(f"RBAC {field_name} must not contain wildcard '*'")


def validate_binding(binding: dict[str, Any]) -> list[str]:
    """Run the single grouped RBAC least-privilege check for a binding."""
    violations: list[str] = []
    subjects = binding.get("subjects", [])
    role_reference = binding.get("roleRef", {})

    if not isinstance(subjects, list) or not subjects:
        violations.append("RBAC binding must define at least one subject")
    elif any(not is_object(subject) for subject in subjects):
        violations.append("RBAC binding subjects must contain only objects")

    if not is_object(role_reference) or not is_non_empty(role_reference.get("name")):
        violations.append("RBAC binding must define roleRef.name")
    elif role_reference.get("name") == "cluster-admin":
        violations.append("RBAC binding must not grant the cluster-admin role")

    return ["RBAC-15 least-privilege role and binding configuration failed: " + "; ".join(violations)] if violations else []
