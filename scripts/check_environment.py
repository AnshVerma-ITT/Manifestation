"""Report which optional development tools are available on this computer."""

import shutil
import subprocess
import sys


OPTIONAL_TOOLS = ("docker", "kubectl", "kind", "minikube", "openssl")


def get_tool_version(command: str) -> str:
    """Return a tool's version or a clear availability message."""
    executable_path = shutil.which(command)
    if executable_path is None:
        return "NOT FOUND"

    try:
        result = subprocess.run(
            [executable_path, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return f"FOUND, version check failed: {error}"

    output = (result.stdout or result.stderr).splitlines()
    return output[0] if output else "FOUND"


def print_environment_report() -> None:
    """Print Python details and availability of optional tools."""
    print("Validating Webhook Demo - environment check")
    print(f"Python: {sys.version.split()[0]} ({sys.executable})")

    for tool_name in OPTIONAL_TOOLS:
        print(f"{tool_name}: {get_tool_version(tool_name)}")

    print("Core demo dependencies: Python standard library only")


def main() -> None:
    print_environment_report()


if __name__ == "__main__":
    main()
