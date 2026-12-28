"""Container image naming and registry policies."""

from app.config import PolicySettings


def get_image_registry(image_name: str) -> str:
    """Return the registry from a Docker-style image reference."""
    image_path = image_name.split("@", maxsplit=1)[0]
    first_path_segment = image_path.split("/", maxsplit=1)[0]

    if "/" not in image_path:
        return "docker.io"

    if "." in first_path_segment or ":" in first_path_segment or first_path_segment == "localhost":
        return first_path_segment.lower()

    return "docker.io"


def validate_container_image(image_name: object, container_name: str, settings: PolicySettings) -> list[str]:
    """Validate image presence, registry allowlist, and immutable reference intent."""
    violations: list[str] = []
    if not isinstance(image_name, str) or not image_name.strip():
        return [f"{container_name} must define a container image"]

    normalized_image = image_name.strip()
    registry = get_image_registry(normalized_image)
    if registry not in settings.allowed_image_registries:
        violations.append(
            f"{container_name} image registry '{registry}' is not in ALLOWED_IMAGE_REGISTRIES"
        )

    final_image_segment = normalized_image.rsplit("/", maxsplit=1)[-1]
    has_tag = ":" in final_image_segment
    has_digest = "@" in normalized_image

    if not has_tag and not has_digest:
        violations.append(f"{container_name} image must use an explicit tag or digest")
    elif final_image_segment.endswith(":latest"):
        violations.append(f"{container_name} image must not use the mutable 'latest' tag")

    return violations
