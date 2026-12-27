"""Send a bundled AdmissionReview sample to a running local server."""

import json
import os
import sys
import urllib.request
from urllib.error import HTTPError, URLError
from pathlib import Path
from typing import Optional


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_FILES = {
    "valid": "valid-pod.json",
    "invalid": "invalid-pod.json",
    "analyze": "invalid-pod.json",
    "remediate": "invalid-pod.json",
}
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = "8080"
DEFAULT_TIMEOUT_SECONDS = 35


def get_sample_path(sample_name: str) -> Path:
    """Return the sample file path or raise a clear usage error."""
    if sample_name not in SAMPLE_FILES:
        raise SystemExit("usage: python3 scripts/send_sample.py [valid|invalid|analyze|remediate]")
    return PROJECT_ROOT / "examples" / SAMPLE_FILES[sample_name]


def build_sample_request(sample_name: str, sample_path: Path) -> urllib.request.Request:
    """Build the HTTP request for the selected sample and endpoint."""
    host = os.environ.get("WEBHOOK_CLIENT_HOST", DEFAULT_HOST)
    port = os.environ.get("WEBHOOK_PORT", DEFAULT_PORT)
    endpoint = {"analyze": "/analyze", "remediate": "/remediate"}.get(sample_name, "/validate")
    request_url = f"http://{host}:{port}{endpoint}"

    return urllib.request.Request(
        request_url,
        data=sample_path.read_bytes(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )


def send_sample(sample_name: str) -> dict:
    """Send one bundled sample and return the decoded AdmissionReview response."""
    sample_path = get_sample_path(sample_name)
    request = build_sample_request(sample_name, sample_path)

    try:
        timeout = float(os.environ.get("CLIENT_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS))
        if timeout <= 0:
            raise ValueError("CLIENT_TIMEOUT_SECONDS must be greater than zero")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        # HTTPError is also a response: include its body to make server-side
        # validation and configuration errors visible instead of a traceback.
        response_body = error.read().decode("utf-8", errors="replace").strip()
        detail = response_body or error.reason
        raise SystemExit(
            f"Server returned HTTP {error.code} ({error.reason}) for {request.full_url}\n{detail}"
        ) from error
    except URLError as error:
        raise SystemExit(
            f"Could not connect to {request.full_url}: {error.reason}. "
            "Make sure the webhook server is running and WEBHOOK_CLIENT_HOST/WEBHOOK_PORT are correct."
        ) from error
    except TimeoutError as error:
        raise SystemExit(
            f"Request to {request.full_url} timed out. Increase CLIENT_TIMEOUT_SECONDS or check the server."
        ) from error
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise SystemExit(f"Server returned an invalid JSON response: {error}") from error
    except ValueError as error:
        raise SystemExit(f"Invalid client configuration: {error}") from error


def main(arguments: Optional[list[str]] = None) -> None:
    """Run the sample client from the command line."""
    command_arguments = sys.argv[1:] if arguments is None else arguments
    sample_name = command_arguments[0] if command_arguments else "valid"
    response = send_sample(sample_name)
    print(json.dumps(response, indent=2))


if __name__ == "__main__":
    main()
