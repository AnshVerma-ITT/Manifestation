"""Application configuration and policy settings."""

from dataclasses import dataclass
import os
from typing import FrozenSet


DEFAULT_ALLOWED_IMAGE_REGISTRIES = frozenset({"docker.io", "ghcr.io", "quay.io"})


@dataclass(frozen=True)
class PolicySettings:
    """Immutable settings used by policy evaluation."""

    allowed_image_registries: FrozenSet[str] = DEFAULT_ALLOWED_IMAGE_REGISTRIES

    @classmethod
    def from_environment(cls) -> "PolicySettings":
        configured_registries = os.environ.get("ALLOWED_IMAGE_REGISTRIES")
        if not configured_registries:
            return cls()

        registries = frozenset(
            registry.strip().lower()
            for registry in configured_registries.split(",")
            if registry.strip()
        )
        return cls(allowed_image_registries=registries)
