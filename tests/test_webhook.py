import json
import unittest
from pathlib import Path

from app.policy import analyze_object
from app.webhook import handle_admission


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    return json.loads((ROOT / "examples" / name).read_text())


def secure_pod():
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "secure-pod", "labels": {"app": "demo"}},
        "spec": {"containers": [{
            "name": "app", "image": "nginx:1.27",
            "securityContext": {
                "runAsNonRoot": True, "privileged": False,
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]}
            },
            "resources": {
                "requests": {"cpu": "100m", "memory": "128Mi"},
                "limits": {"cpu": "500m", "memory": "256Mi"}
            },
            "livenessProbe": {"httpGet": {"path": "/", "port": 80}},
            "readinessProbe": {"httpGet": {"path": "/", "port": 80}}
        }]}
    }


class WebhookTests(unittest.TestCase):
    def test_valid_pod_is_allowed(self):
        response = handle_admission(load("valid-pod.json"))
        self.assertTrue(response["response"]["allowed"])
        self.assertEqual(response["response"]["uid"], "demo-valid-001")

    def test_invalid_pod_is_rejected(self):
        response = handle_admission(load("invalid-pod.json"))
        self.assertFalse(response["response"]["allowed"])
        message = response["response"]["status"]["message"]
        self.assertIn("metadata.labels.app", message)
        self.assertIn("privileged", message)
        self.assertIn("readOnlyRootFilesystem", message)
        self.assertIn("livenessProbe", message)

    def test_analyzer_reports_without_rejecting(self):
        response = handle_admission(load("invalid-pod.json"), mode="analyze")
        self.assertTrue(response["response"]["allowed"])
        self.assertIn("demo.webhook/report", response["response"]["auditAnnotations"])

    def test_pod_rejects_host_access_and_hostpath(self):
        pod = secure_pod()
        pod["spec"].update({"hostPID": True, "hostNetwork": True})
        pod["spec"]["volumes"] = [{"name": "host", "hostPath": {"path": "/etc"}}]
        report = analyze_object(pod)
        self.assertFalse(report["allowed"])
        self.assertTrue(any("hostPID" in x for x in report["violations"]))
        self.assertTrue(any("hostPath" in x for x in report["violations"]))

    def test_pod_rejects_added_capabilities_and_privilege_escalation(self):
        pod = secure_pod()
        sc = pod["spec"]["containers"][0]["securityContext"]
        sc["allowPrivilegeEscalation"] = True
        sc["capabilities"]["add"] = ["SYS_ADMIN"]
        report = analyze_object(pod)
        self.assertFalse(report["allowed"])
        self.assertTrue(any("allowPrivilegeEscalation" in x for x in report["violations"]))
        self.assertTrue(any("must not add Linux capabilities" in x for x in report["violations"]))

    def test_pod_requires_limits_and_probes(self):
        pod = secure_pod()
        c = pod["spec"]["containers"][0]
        del c["resources"]["limits"]["memory"]
        del c["readinessProbe"]
        report = analyze_object(pod)
        self.assertFalse(report["allowed"])
        self.assertTrue(any("resources.limits" in x for x in report["violations"]))
        self.assertTrue(any("readinessProbe" in x for x in report["violations"]))

    def test_pod_rejects_sensitive_literal_environment_value(self):
        pod = secure_pod()
        pod["spec"]["containers"][0]["env"] = [{"name": "API_TOKEN", "value": "plaintext"}]
        report = analyze_object(pod)
        self.assertFalse(report["allowed"])
        self.assertTrue(any("secretKeyRef" in x for x in report["violations"]))

    def test_pod_accepts_sensitive_env_from_secret_reference(self):
        pod = secure_pod()
        pod["spec"]["containers"][0]["env"] = [{
            "name": "API_TOKEN",
            "valueFrom": {"secretKeyRef": {"name": "app-secret", "key": "token"}}
        }]
        self.assertTrue(analyze_object(pod)["allowed"])

    def test_network_policy_requires_explicit_policy_types_and_rules(self):
        obj = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
               "metadata": {"name": "deny-by-default"},
               "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
                        "ingress": [], "egress": []}}
        self.assertTrue(analyze_object(obj)["allowed"])
        del obj["spec"]["egress"]
        self.assertFalse(analyze_object(obj)["allowed"])

    def test_rbac_role_rejects_wildcard_permissions(self):
        obj = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
               "metadata": {"name": "wide-role"},
               "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}
        report = analyze_object(obj)
        self.assertFalse(report["allowed"])
        self.assertGreaterEqual(len(report["violations"]), 3)

    def test_rbac_binding_rejects_cluster_admin(self):
        obj = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
               "metadata": {"name": "admin-binding"},
               "subjects": [{"kind": "User", "name": "developer"}],
               "roleRef": {"apiGroup": "rbac.authorization.k8s.io",
                           "kind": "ClusterRole", "name": "cluster-admin"}}
        self.assertFalse(analyze_object(obj)["allowed"])

    def test_non_target_kind_is_allowed(self):
        obj = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "sample"}}
        self.assertTrue(analyze_object(obj)["allowed"])


if __name__ == "__main__":
    unittest.main()
