"""Translate AdmissionReview requests into Kubernetes admission responses."""

from typing import Any, Optional

from app.errors import AdmissionRequestError
from app.policy import PolicyEngine


ADMISSION_REVIEW_API_VERSION = "admission.k8s.io/v1"
ADMISSION_REVIEW_KIND = "AdmissionReview"
ANALYZE_MODE = "analyze"
VALIDATE_MODE = "validate"


class AdmissionWebhook:
    """Handle admission requests independently of the HTTP transport."""

    def __init__(self, policy_engine: Optional[PolicyEngine] = None) -> None:
        self._policy_engine = policy_engine or PolicyEngine()

    def handle(self, admission_review: object, mode: str = VALIDATE_MODE) -> dict[str, Any]:
        """Return an AdmissionReview response for a valid AdmissionReview request."""
        if mode not in (VALIDATE_MODE, ANALYZE_MODE):
            raise AdmissionRequestError(f"unsupported admission mode: {mode}")
        if not isinstance(admission_review, dict):
            raise AdmissionRequestError("request body must be a JSON object")

        admission_request = admission_review.get("request")
        if not isinstance(admission_request, dict):
            raise AdmissionRequestError("AdmissionReview.request is required")

        request_uid = admission_request.get("uid")
        if not isinstance(request_uid, str) or not request_uid.strip():
            raise AdmissionRequestError("AdmissionReview.request.uid is required")

        resource = admission_request.get("object")
        if not isinstance(resource, dict):
            raise AdmissionRequestError("AdmissionReview.request.object must be a JSON object")

        report = self._policy_engine.analyze(resource)
        is_analysis_only = mode == ANALYZE_MODE
        return self._build_response(
            request_uid,
            allowed=True if is_analysis_only else report["allowed"],
            message=report["message"],
            audit_report=report if is_analysis_only else None,
        )

    @staticmethod
    def _build_response(
        request_uid: str,
        allowed: bool,
        message: str,
        audit_report: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        response: dict[str, Any] = {"uid": request_uid, "allowed": allowed}
        if message:
            response["status"] = {"message": message}
        if audit_report is not None:
            response["auditAnnotations"] = {"demo.webhook/report": audit_report}

        return {
            "apiVersion": ADMISSION_REVIEW_API_VERSION,
            "kind": ADMISSION_REVIEW_KIND,
            "response": response,
        }


_DEFAULT_WEBHOOK = AdmissionWebhook()


def handle_admission(admission_review: object, mode: str = VALIDATE_MODE) -> dict[str, Any]:
    """Backward-compatible function used by the HTTP server and examples."""
    return _DEFAULT_WEBHOOK.handle(admission_review, mode)
