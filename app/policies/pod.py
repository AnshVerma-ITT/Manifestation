"""Security and configuration policies for Kubernetes Pods."""

import re
from typing import Any

from app.config import PolicySettings
from app.policies.common import is_non_empty, is_object
from app.policies.image import validate_container_image


SENSITIVE_ENVIRONMENT_NAME = re.compile(
    r"(PASS(WORD)?|TOKEN|SECRET|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)",
    re.IGNORECASE,
)
REQUIRED_RESOURCE_TYPES = ("cpu", "memory")
REQUIRED_PROBES = ("livenessProbe", "readinessProbe")
CONTAINER_GROUPS = ("initContainers", "containers")
HOST_NAMESPACE_OPTIONS = ("hostPID", "hostNetwork", "hostIPC")


def validate_pod(pod: dict[str, Any], settings: PolicySettings) -> list[str]:
    """Run the 13 grouped Pod policy checks and return at most 13 findings."""
    violations: list[str] = []
    _append_grouped_check(
        violations, "POD-01 application label", lambda found: _validate_application_label(pod, found)
    )

    pod_spec = pod.get("spec")
    if not is_object(pod_spec):
        violations.append("POD-02 Pod specification: spec must be an object")
        return violations

    _append_grouped_check(
        violations, "POD-03 host namespace isolation", lambda found: _validate_host_isolation(pod_spec, found)
    )
    _append_grouped_check(
        violations, "POD-04 hostPath volumes", lambda found: _validate_host_path_volumes(pod_spec, found)
    )
    _append_grouped_check(
        violations, "POD-05 service-account token mounting", lambda found: _validate_service_account_token(pod_spec, found)
    )
    _append_grouped_check(
        violations, "POD-06 seccomp profile", lambda found: _validate_pod_seccomp_profile(pod_spec, found)
    )

    containers = pod_spec.get("containers")
    init_containers = pod_spec.get("initContainers", [])
    _append_grouped_check(
        violations,
        "POD-07 container inventory and identity",
        lambda found: _validate_container_inventory(containers, init_containers, found),
    )

    all_containers = []
    for group in (containers, init_containers):
        if isinstance(group, list):
            all_containers.extend(item for item in group if is_object(item))

    _append_grouped_check(
        violations,
        "POD-08 container security context and capabilities",
        lambda found: _validate_group_for_containers(all_containers, _validate_container_security, found),
    )
    _append_grouped_check(
        violations,
        "POD-09 CPU and memory requests and limits",
        lambda found: _validate_group_for_containers(all_containers, _validate_container_resources, found),
    )
    _append_grouped_check(
        violations,
        "POD-10 image registry and version reference",
        lambda found: _validate_images(all_containers, settings, found),
    )
    _append_grouped_check(
        violations,
        "POD-11 sensitive environment variables",
        lambda found: _validate_group_for_containers(all_containers, _validate_container_environment, found),
    )
    regular_containers = [item for item in (containers if isinstance(containers, list) else []) if is_object(item)]
    _append_grouped_check(
        violations,
        "POD-12 liveness and readiness probes",
        lambda found: _validate_group_for_containers(regular_containers, _validate_container_probes, found),
    )
    _append_grouped_check(
        violations,
        "POD-13 container port and hostPort configuration",
        lambda found: _validate_group_for_containers(all_containers, _validate_container_ports, found),
    )
    return violations


def _append_grouped_check(violations: list[str], check_name: str, validator: Any) -> None:
    """Record one finding per named check, even if several fields fail."""
    details: list[str] = []
    validator(details)
    if details:
        violations.append(f"{check_name} failed: " + "; ".join(details))


def _validate_container_inventory(
    containers: Any, init_containers: Any, violations: list[str]
) -> None:
    if not isinstance(containers, list) or not containers:
        violations.append("spec.containers must contain at least one container")
    for group_name, group in (("containers", containers), ("initContainers", init_containers)):
        if not isinstance(group, list):
            violations.append(f"spec.{group_name} must be a list")
            continue
        for index, container in enumerate(group):
            if not is_object(container):
                violations.append(f"spec.{group_name}[{index}] must be an object")
            elif not is_non_empty(container.get("name")):
                violations.append(f"spec.{group_name}[{index}] must define a non-empty name")


def _validate_group_for_containers(
    containers: list[dict[str, Any]], validator: Any, violations: list[str]
) -> None:
    for index, container in enumerate(containers):
        container_name = f"container '{container.get('name', index)}'"
        validator(container, container_name, violations)


def _validate_images(
    containers: list[dict[str, Any]], settings: PolicySettings, violations: list[str]
) -> None:
    for index, container in enumerate(containers):
        container_name = f"container '{container.get('name', index)}'"
        _validate_container_image(container, container_name, settings, violations)


def _validate_application_label(pod: dict[str, Any], violations: list[str]) -> None:
    metadata = pod.get("metadata")
    labels = metadata.get("labels", {}) if is_object(metadata) else {}
    if not is_object(labels) or not is_non_empty(labels.get("app")):
        violations.append("metadata.labels.app must be present and non-empty")


def _validate_host_isolation(pod_spec: dict[str, Any], violations: list[str]) -> None:
    for option in HOST_NAMESPACE_OPTIONS:
        if pod_spec.get(option) is True:
            violations.append(f"spec.{option} must not be true")


def _validate_host_path_volumes(pod_spec: dict[str, Any], violations: list[str]) -> None:
    volumes = pod_spec.get("volumes", [])
    if not isinstance(volumes, list):
        violations.append("spec.volumes must be a list")
        return

    for volume_index, volume in enumerate(volumes):
        if is_object(volume) and "hostPath" in volume:
            violations.append(f"spec.volumes[{volume_index}].hostPath is not allowed")
        elif not is_object(volume):
            violations.append(f"spec.volumes[{volume_index}] must be an object")


def _validate_service_account_token(pod_spec: dict[str, Any], violations: list[str]) -> None:
    if pod_spec.get("automountServiceAccountToken") is True:
        violations.append("spec.automountServiceAccountToken should be false unless the workload requires Kubernetes API access")


def _validate_pod_seccomp_profile(pod_spec: dict[str, Any], violations: list[str]) -> None:
    pod_security_context = pod_spec.get("securityContext", {})
    seccomp_profile = pod_security_context.get("seccompProfile", {}) if is_object(pod_security_context) else {}
    profile_type = seccomp_profile.get("type") if is_object(seccomp_profile) else None
    if profile_type not in ("RuntimeDefault", "Localhost"):
        violations.append("spec.securityContext.seccompProfile.type must be RuntimeDefault or Localhost")


def _validate_container_identity(
    container: dict[str, Any], container_name: str, violations: list[str]
) -> None:
    if not is_non_empty(container.get("name")):
        violations.append(f"{container_name} must define a non-empty name")


def _validate_container_ports(
    container: dict[str, Any], container_name: str, violations: list[str]
) -> None:
    ports = container.get("ports", [])
    if not isinstance(ports, list):
        violations.append(f"{container_name} ports must be a list")
        return
    for port_index, port in enumerate(ports):
        if not is_object(port):
            violations.append(f"{container_name} ports[{port_index}] must be an object")
        elif port.get("hostPort", 0) not in (0, None):
            violations.append(f"{container_name} ports[{port_index}].hostPort must not be set")


def _validate_container_security(
    container: dict[str, Any], container_name: str, violations: list[str]
) -> None:
    security_context = container.get("securityContext", {})
    if not is_object(security_context):
        security_context = {}

    required_settings = {
        "runAsNonRoot": True,
        "privileged": False,
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
    }
    for setting, expected_value in required_settings.items():
        if security_context.get(setting) is not expected_value:
            violations.append(
                f"{container_name} must explicitly set securityContext.{setting}={str(expected_value).lower()}"
            )

    _validate_linux_capabilities(security_context, container_name, violations)
    if security_context.get("procMount") == "Unmasked":
        violations.append(f"{container_name} must not use securityContext.procMount=Unmasked")


def _validate_linux_capabilities(
    security_context: dict[str, Any], container_name: str, violations: list[str]
) -> None:
    capabilities = security_context.get("capabilities", {})
    if not is_object(capabilities):
        capabilities = {}

    dropped_capabilities = capabilities.get("drop", [])
    if not isinstance(dropped_capabilities, list) or "ALL" not in dropped_capabilities:
        violations.append(f"{container_name} must drop ALL Linux capabilities")

    added_capabilities = capabilities.get("add", [])
    if added_capabilities:
        violations.append(f"{container_name} must not add Linux capabilities")


def _validate_container_resources(
    container: dict[str, Any], container_name: str, violations: list[str]
) -> None:
    resources = container.get("resources", {})
    if not is_object(resources):
        resources = {}

    for resource_group in ("requests", "limits"):
        configured_values = resources.get(resource_group, {})
        if not is_object(configured_values) or any(
            not is_non_empty(configured_values.get(resource_type))
            for resource_type in REQUIRED_RESOURCE_TYPES
        ):
            violations.append(
                f"{container_name} must define resources.{resource_group}.cpu and resources.{resource_group}.memory"
            )


def _validate_container_image(
    container: dict[str, Any],
    container_name: str,
    settings: PolicySettings,
    violations: list[str],
) -> None:
    violations.extend(validate_container_image(container.get("image"), container_name, settings))


def _validate_container_environment(
    container: dict[str, Any], container_name: str, violations: list[str]
) -> None:
    environment = container.get("env", [])
    if not isinstance(environment, list):
        violations.append(f"{container_name} env must be a list")
        return

    for variable_index, variable in enumerate(environment):
        if not is_object(variable):
            violations.append(f"{container_name} env[{variable_index}] must be an object")
            continue

        variable_name = str(variable.get("name", ""))
        if not SENSITIVE_ENVIRONMENT_NAME.search(variable_name):
            continue

        value_from = variable.get("valueFrom", {})
        secret_reference = value_from.get("secretKeyRef") if is_object(value_from) else None
        has_valid_secret_reference = (
            is_object(secret_reference)
            and is_non_empty(secret_reference.get("name"))
            and is_non_empty(secret_reference.get("key"))
        )
        if not has_valid_secret_reference:
            violations.append(
                f"{container_name} env[{variable_index}] sensitive variable '{variable_name}' "
                "must use valueFrom.secretKeyRef instead of a literal value"
            )


def _validate_container_probes(
    container: dict[str, Any], container_name: str, violations: list[str]
) -> None:
    for probe_name in REQUIRED_PROBES:
        if not is_object(container.get(probe_name)) or not container[probe_name]:
            violations.append(f"{container_name} must define {probe_name}")
