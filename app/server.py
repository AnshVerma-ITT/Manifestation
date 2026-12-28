"""HTTP adapter for the local validating admission webhook demonstration."""

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from json import JSONDecodeError
from typing import Any, Optional

from app.ai_remediation import AIServiceError, explain_findings
from app.errors import AdmissionRequestError
from app.webhook import ANALYZE_MODE, handle_admission


HEALTH_ENDPOINT = "/healthz"
VALIDATE_ENDPOINT = "/validate"
ANALYZE_ENDPOINT = "/analyze"
REMEDIATE_ENDPOINT = "/remediate"
MAX_REQUEST_BYTES = 1_048_576


class WebhookRequestHandler(BaseHTTPRequestHandler):
    """Adapt HTTP requests to the transport-independent admission handler."""

    def do_GET(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path == HEALTH_ENDPOINT:
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path == REMEDIATE_ENDPOINT:
            self._handle_remediation()
            return

        mode = self._get_admission_mode()
        if mode is None:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "use /validate, /analyze, or /remediate"},
            )
            return

        try:
            request_body = self._read_json_body()
            response = handle_admission(request_body, mode)
        except (AdmissionRequestError, JSONDecodeError, UnicodeDecodeError) as error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
            return

        self._send_json(HTTPStatus.OK, response)

    def _handle_remediation(self) -> None:
        try:
            admission_review = self._read_json_body()
            analysis_response = handle_admission(admission_review, ANALYZE_MODE)
            audit_report = analysis_response["response"].get("auditAnnotations", {}).get(
                "demo.webhook/report"
            )
            if audit_report is None:
                raise AdmissionRequestError("unable to obtain analyzer report")
            remediation = explain_findings(audit_report)
            self._send_json(HTTPStatus.OK, {"report": audit_report, "ai_remediation": remediation})
        except (AdmissionRequestError, JSONDecodeError, UnicodeDecodeError) as error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except AIServiceError as error:
            # The policy analysis has already succeeded. AI is an optional advisory
            # feature, so preserve the deterministic report and return a usable
            # response instead of failing the entire remediation request.
            self._send_json(
                HTTPStatus.OK,
                {
                    "report": audit_report,
                    "ai_remediation": {
                        "status": "unavailable",
                        "message": str(error),
                        "recommendations": [],
                        "advisory_only": True,
                    },
                },
            )

    def _get_admission_mode(self) -> Optional[str]:
        if self.path == VALIDATE_ENDPOINT:
            return "validate"
        if self.path == ANALYZE_ENDPOINT:
            return ANALYZE_MODE
        return None

    def _read_json_body(self) -> Any:
        content_length = self.headers.get("Content-Length")
        if content_length is None:
            raise AdmissionRequestError("Content-Length header is required")

        try:
            request_size = int(content_length)
        except ValueError as error:
            raise AdmissionRequestError("Content-Length must be an integer") from error

        if request_size <= 0:
            raise AdmissionRequestError("request body must not be empty")
        if request_size > MAX_REQUEST_BYTES:
            raise AdmissionRequestError("request body exceeds the 1 MiB limit")

        raw_body = self.rfile.read(request_size)
        if len(raw_body) != request_size:
            raise AdmissionRequestError("request body ended before Content-Length bytes were received")

        return json.loads(raw_body)

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        response_body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response_body)))
        self.end_headers()
        self.wfile.write(response_body)

    def log_message(self, format_string: str, *args: Any) -> None:
        print(f"{self.address_string()} - {format_string % args}")


def main() -> None:
    """Start the local HTTP server using environment-based host and port."""
    host = os.environ.get("WEBHOOK_HOST", "127.0.0.1")
    port = int(os.environ.get("WEBHOOK_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), WebhookRequestHandler)
    print(f"validating webhook listening on http://{host}:{port}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
