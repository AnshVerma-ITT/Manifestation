"""Small shared helpers for policy validators."""

from typing import Any


def is_non_empty(value: Any) -> bool:
    """Return whether a policy field has a meaningful configured value."""
    return value is not None and value != "" and value is not False


def is_object(value: Any) -> bool:
    """Return whether a value represents a JSON object."""
    return isinstance(value, dict)


def resource_identity(resource: dict[str, Any]) -> tuple[str, str, str]:
    """Extract the resource kind, API version, and metadata name safely."""
    metadata = resource.get("metadata")
    if not is_object(metadata):
        metadata = {}

    return (
        str(resource.get("kind", "Unknown")),
        str(resource.get("apiVersion", "")),
        str(metadata.get("name") or "<unnamed>"),
    )
