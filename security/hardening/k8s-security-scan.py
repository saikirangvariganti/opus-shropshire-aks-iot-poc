"""
k8s-security-scan.py
Kubernetes Security Scanner for Opus Shropshire Biometric Platform
Scans deployment manifests for security misconfigurations.
File-based analysis only — no live Kubernetes API calls.
"""

import json
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


class SecurityScanner:
    """Scans Kubernetes manifests for security issues."""

    def __init__(self, manifests_dir: str = None):
        self.manifests_dir = Path(manifests_dir) if manifests_dir else Path(__file__).parent.parent.parent / "k8s"
        self.findings: list[dict] = []
        self.scan_results: dict = {}

    def scan_deployment_security(self, manifest_path: str) -> dict:
        """
        Scan a deployment manifest file for security misconfigurations.

        Args:
            manifest_path: Path to the YAML manifest file

        Returns:
            dict with findings and severity levels
        """
        path = Path(manifest_path)
        if not path.exists():
            return {"error": f"File not found: {manifest_path}", "findings": []}

        findings = []

        if not YAML_AVAILABLE:
            return {"error": "PyYAML not installed", "findings": []}

        with open(path, "r") as f:
            content = f.read()

        try:
            docs = list(yaml.safe_load_all(content))
        except yaml.YAMLError as e:
            return {"error": f"YAML parse error: {e}", "findings": []}

        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind", "")
            name = doc.get("metadata", {}).get("name", "unknown")

            if kind == "Deployment":
                pod_spec = doc.get("spec", {}).get("template", {}).get("spec", {})
                findings.extend(self.check_pod_security_context(pod_spec, f"{kind}/{name}"))
                findings.extend(self.check_resource_limits(pod_spec, f"{kind}/{name}"))
                findings.extend(self._check_image_security(pod_spec, f"{kind}/{name}"))
                findings.extend(self._check_service_account(pod_spec, f"{kind}/{name}"))

        return {
            "manifest": str(manifest_path),
            "findings": findings,
            "total_issues": len(findings),
            "critical": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
            "high": sum(1 for f in findings if f.get("severity") == "HIGH"),
            "medium": sum(1 for f in findings if f.get("severity") == "MEDIUM"),
        }

    def check_pod_security_context(self, spec: dict, resource_name: str = "unknown") -> list[dict]:
        """
        Check pod and container security context settings.

        Args:
            spec: Pod spec dictionary
            resource_name: Name of the resource for reporting

        Returns:
            List of security findings
        """
        findings = []
        pod_sc = spec.get("securityContext", {})

        # Check runAsNonRoot at pod level
        if not pod_sc.get("runAsNonRoot", False):
            # Check containers individually
            containers = spec.get("containers", [])
            for container in containers:
                container_sc = container.get("securityContext", {})
                if not container_sc.get("runAsNonRoot", False):
                    run_as_user = container_sc.get("runAsUser", pod_sc.get("runAsUser", 0))
                    if run_as_user == 0:
                        findings.append({
                            "resource": resource_name,
                            "container": container.get("name", "unknown"),
                            "severity": "CRITICAL",
                            "check": "runAsNonRoot",
                            "message": "Container may run as root (runAsNonRoot not set or runAsUser=0)",
                            "remediation": "Set securityContext.runAsNonRoot: true and runAsUser to a non-zero UID"
                        })

        # Check readOnlyRootFilesystem
        containers = spec.get("containers", [])
        for container in containers:
            container_sc = container.get("securityContext", {})
            if not container_sc.get("readOnlyRootFilesystem", False):
                findings.append({
                    "resource": resource_name,
                    "container": container.get("name", "unknown"),
                    "severity": "HIGH",
                    "check": "readOnlyRootFilesystem",
                    "message": "Container does not use read-only root filesystem",
                    "remediation": "Set securityContext.readOnlyRootFilesystem: true"
                })

            # Check privileged
            if container_sc.get("privileged", False):
                findings.append({
                    "resource": resource_name,
                    "container": container.get("name", "unknown"),
                    "severity": "CRITICAL",
                    "check": "privileged",
                    "message": "Container is running in privileged mode",
                    "remediation": "Remove privileged: true from securityContext"
                })

            # Check allowPrivilegeEscalation
            if container_sc.get("allowPrivilegeEscalation", True):
                findings.append({
                    "resource": resource_name,
                    "container": container.get("name", "unknown"),
                    "severity": "HIGH",
                    "check": "allowPrivilegeEscalation",
                    "message": "Container allows privilege escalation",
                    "remediation": "Set securityContext.allowPrivilegeEscalation: false"
                })

            # Check capabilities
            capabilities = container_sc.get("capabilities", {})
            adds = capabilities.get("add", [])
            dangerous_caps = ["SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL"]
            for cap in adds:
                if cap in dangerous_caps:
                    findings.append({
                        "resource": resource_name,
                        "container": container.get("name", "unknown"),
                        "severity": "CRITICAL",
                        "check": "capabilities",
                        "message": f"Container has dangerous capability: {cap}",
                        "remediation": f"Remove {cap} from capabilities.add"
                    })

        return findings

    def check_resource_limits(self, spec: dict, resource_name: str = "unknown") -> list[dict]:
        """
        Check that containers have resource requests and limits set.

        Args:
            spec: Pod spec dictionary
            resource_name: Name of the resource for reporting

        Returns:
            List of security findings
        """
        findings = []
        containers = spec.get("containers", []) + spec.get("initContainers", [])

        for container in containers:
            resources = container.get("resources", {})
            limits = resources.get("limits", {})
            requests = resources.get("requests", {})

            if not limits.get("cpu"):
                findings.append({
                    "resource": resource_name,
                    "container": container.get("name", "unknown"),
                    "severity": "MEDIUM",
                    "check": "cpu_limits",
                    "message": "No CPU limit set — container can starve other workloads",
                    "remediation": "Set resources.limits.cpu"
                })

            if not limits.get("memory"):
                findings.append({
                    "resource": resource_name,
                    "container": container.get("name", "unknown"),
                    "severity": "HIGH",
                    "check": "memory_limits",
                    "message": "No memory limit set — container can cause OOM on the node",
                    "remediation": "Set resources.limits.memory"
                })

            if not requests.get("cpu"):
                findings.append({
                    "resource": resource_name,
                    "container": container.get("name", "unknown"),
                    "severity": "MEDIUM",
                    "check": "cpu_requests",
                    "message": "No CPU request set",
                    "remediation": "Set resources.requests.cpu"
                })

            if not requests.get("memory"):
                findings.append({
                    "resource": resource_name,
                    "container": container.get("name", "unknown"),
                    "severity": "MEDIUM",
                    "check": "memory_requests",
                    "message": "No memory request set",
                    "remediation": "Set resources.requests.memory"
                })

        return findings

    def _check_image_security(self, spec: dict, resource_name: str) -> list[dict]:
        """Check container image security (tag, digest)."""
        findings = []
        containers = spec.get("containers", [])

        for container in containers:
            image = container.get("image", "")
            name = container.get("name", "unknown")

            if image.endswith(":latest") or ":" not in image:
                findings.append({
                    "resource": resource_name,
                    "container": name,
                    "severity": "HIGH",
                    "check": "image_tag",
                    "message": f"Image uses 'latest' tag or no tag: {image}",
                    "remediation": "Pin to a specific image digest for reproducibility"
                })

            if container.get("imagePullPolicy", "") not in ["Always", "IfNotPresent"]:
                findings.append({
                    "resource": resource_name,
                    "container": name,
                    "severity": "MEDIUM",
                    "check": "imagePullPolicy",
                    "message": "imagePullPolicy not explicitly set",
                    "remediation": "Set imagePullPolicy: Always for production workloads"
                })

        return findings

    def _check_service_account(self, spec: dict, resource_name: str) -> list[dict]:
        """Check service account configuration."""
        findings = []

        if spec.get("automountServiceAccountToken", True):
            findings.append({
                "resource": resource_name,
                "severity": "HIGH",
                "check": "automountServiceAccountToken",
                "message": "Service account token is auto-mounted",
                "remediation": "Set automountServiceAccountToken: false unless the pod needs API access"
            })

        return findings

    def generate_security_report(self) -> dict:
        """
        Generate a comprehensive security report for all manifests in the k8s directory.

        Returns:
            dict containing all scan results and summary
        """
        report = {
            "report_title": "Opus Shropshire AKS Security Scan Report",
            "scan_target": str(self.manifests_dir),
            "manifests_scanned": [],
            "total_findings": 0,
            "severity_summary": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "all_findings": [],
            "passed_checks": [],
            "recommendations": []
        }

        if not self.manifests_dir.exists():
            report["error"] = f"Manifests directory not found: {self.manifests_dir}"
            return report

        manifest_files = list(self.manifests_dir.glob("*.yaml")) + list(self.manifests_dir.glob("*.yml"))

        for manifest_file in sorted(manifest_files):
            result = self.scan_deployment_security(str(manifest_file))
            report["manifests_scanned"].append(str(manifest_file.name))

            if "findings" in result:
                findings = result["findings"]
                report["all_findings"].extend(findings)
                for finding in findings:
                    severity = finding.get("severity", "MEDIUM")
                    report["severity_summary"][severity] = report["severity_summary"].get(severity, 0) + 1

        report["total_findings"] = len(report["all_findings"])

        # Add recommendations
        if report["severity_summary"]["CRITICAL"] > 0:
            report["recommendations"].append("IMMEDIATE ACTION: Fix all CRITICAL findings before deployment")
        if report["severity_summary"]["HIGH"] > 0:
            report["recommendations"].append("HIGH PRIORITY: Resolve HIGH severity findings within 48 hours")

        report["recommendations"].extend([
            "Enable OPA Gatekeeper for policy enforcement at admission time",
            "Run Trivy or Grype for container image vulnerability scanning",
            "Configure Falco for runtime security monitoring",
            "Enable Azure Defender for Containers"
        ])

        return report


def main():
    scanner = SecurityScanner()
    report = scanner.generate_security_report()
    print(json.dumps(report, indent=2, default=str))
    return 0 if report["severity_summary"].get("CRITICAL", 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
