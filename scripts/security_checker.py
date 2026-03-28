"""
security_checker.py
Security Checker for Opus Shropshire AKS IoT POC
Validates network policies, RBAC, pod security, and Key Vault configuration.
File-based checks only — no live Kubernetes or Azure API calls.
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


REPO_ROOT = Path(__file__).parent.parent


class SecurityChecker:
    """Checks security configuration for the Opus Shropshire biometric platform."""

    def __init__(self, repo_root: str = None):
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.findings: list[dict] = []
        self.check_results: dict[str, Any] = {}

    def check_network_policies(self) -> dict:
        """
        Check Kubernetes NetworkPolicy configuration.

        Returns:
            dict with check results
        """
        result = {
            "check": "network_policies",
            "passed": True,
            "findings": []
        }

        k8s_dir = self.repo_root / "k8s"
        np_file = k8s_dir / "network-policy.yaml"

        if not np_file.exists():
            result["passed"] = False
            result["findings"].append({
                "severity": "CRITICAL",
                "message": "NetworkPolicy manifest not found — pods have unrestricted network access"
            })
            return result

        content = np_file.read_text()

        # Check for deny-all policy
        if "deny-all" in content.lower() or ("policyTypes" in content and "Ingress" in content):
            result["findings"].append({
                "severity": "INFO",
                "message": "Default deny-all ingress policy found"
            })
        else:
            result["findings"].append({
                "severity": "HIGH",
                "message": "No default deny-all NetworkPolicy found — traffic may be unrestricted"
            })

        # Check for egress control
        if "Egress" in content:
            result["findings"].append({
                "severity": "INFO",
                "message": "Egress control policies found"
            })
        else:
            result["findings"].append({
                "severity": "MEDIUM",
                "message": "No egress NetworkPolicy found — outbound traffic may be unrestricted"
            })

        # Check namespace selector
        if "biometric-platform" in content:
            result["findings"].append({
                "severity": "INFO",
                "message": "Network policy scoped to biometric-platform namespace"
            })

        return result

    def check_rbac_config(self) -> dict:
        """
        Check RBAC configuration for least privilege.

        Returns:
            dict with check results
        """
        result = {
            "check": "rbac_config",
            "passed": True,
            "findings": []
        }

        rbac_file = self.repo_root / "k8s" / "rbac.yaml"

        if not rbac_file.exists():
            result["passed"] = False
            result["findings"].append({
                "severity": "CRITICAL",
                "message": "RBAC manifest not found"
            })
            return result

        content = rbac_file.read_text()

        # Check for ClusterRole
        if "ClusterRole" in content:
            result["findings"].append({
                "severity": "INFO",
                "message": "ClusterRole defined"
            })
        else:
            result["findings"].append({
                "severity": "WARNING",
                "message": "No ClusterRole found in RBAC manifest"
            })

        # Check for wildcard permissions
        if '"*"' in content or "\"*\"" in content or "- '*'" in content:
            result["passed"] = False
            result["findings"].append({
                "severity": "CRITICAL",
                "message": "Wildcard (*) permissions found in RBAC — violates least privilege"
            })

        # Check service accounts have automountServiceAccountToken: false
        if "automountServiceAccountToken: false" in content:
            result["findings"].append({
                "severity": "INFO",
                "message": "Service accounts have automountServiceAccountToken disabled"
            })
        else:
            result["findings"].append({
                "severity": "HIGH",
                "message": "Service accounts should set automountServiceAccountToken: false"
            })

        # Check for RoleBinding (namespace-scoped preferred over ClusterRoleBinding)
        if "RoleBinding" in content:
            result["findings"].append({
                "severity": "INFO",
                "message": "Namespace-scoped RoleBinding found (preferred over ClusterRoleBinding)"
            })

        return result

    def check_pod_security(self) -> dict:
        """
        Check pod security context settings.

        Returns:
            dict with check results
        """
        result = {
            "check": "pod_security",
            "passed": True,
            "findings": []
        }

        deployment_file = self.repo_root / "k8s" / "deployment.yaml"

        if not deployment_file.exists():
            result["passed"] = False
            result["findings"].append({
                "severity": "ERROR",
                "message": "Deployment manifest not found"
            })
            return result

        content = deployment_file.read_text()

        security_checks = [
            ("runAsNonRoot: true", "runAsNonRoot", "CRITICAL"),
            ("readOnlyRootFilesystem: true", "readOnlyRootFilesystem", "HIGH"),
            ("allowPrivilegeEscalation: false", "allowPrivilegeEscalation disabled", "HIGH"),
            ("seccompProfile", "seccomp profile", "MEDIUM"),
            ("capabilities", "capabilities configuration", "MEDIUM"),
        ]

        for pattern, description, severity_if_missing in security_checks:
            if pattern in content:
                result["findings"].append({
                    "severity": "INFO",
                    "message": f"Security control present: {description}"
                })
            else:
                result["findings"].append({
                    "severity": severity_if_missing,
                    "message": f"Security control missing or not verified: {description}"
                })
                if severity_if_missing == "CRITICAL":
                    result["passed"] = False

        # Check resource limits
        if "limits:" in content and ("cpu:" in content or "memory:" in content):
            result["findings"].append({
                "severity": "INFO",
                "message": "Resource limits configured"
            })
        else:
            result["findings"].append({
                "severity": "HIGH",
                "message": "Resource limits not found in deployment"
            })

        return result

    def check_key_vault_config(self) -> dict:
        """
        Check Key Vault Terraform configuration for security settings.

        Returns:
            dict with check results
        """
        result = {
            "check": "key_vault_config",
            "passed": True,
            "findings": []
        }

        kv_tf = self.repo_root / "terraform" / "modules" / "security" / "main.tf"

        if not kv_tf.exists():
            result["passed"] = False
            result["findings"].append({
                "severity": "ERROR",
                "message": "Key Vault Terraform module not found"
            })
            return result

        content = kv_tf.read_text()

        kv_checks = [
            ("purge_protection_enabled   = true", "Purge protection", "CRITICAL"),
            ("soft_delete_retention_days", "Soft delete", "HIGH"),
            ("default_action.*=.*\"Deny\"", "Network ACL default deny", "HIGH"),
            ("private_endpoint", "Private endpoint", "HIGH"),
            ("enable_rbac_authorization", "RBAC authorization", "MEDIUM"),
        ]

        for pattern, description, severity_if_missing in kv_checks:
            import re
            if re.search(pattern, content):
                result["findings"].append({
                    "severity": "INFO",
                    "message": f"Key Vault control present: {description}"
                })
            else:
                result["findings"].append({
                    "severity": severity_if_missing,
                    "message": f"Key Vault control not found: {description}"
                })
                if severity_if_missing == "CRITICAL":
                    result["passed"] = False

        return result

    def generate_security_report(self) -> dict:
        """
        Generate a comprehensive security report across all checks.

        Returns:
            dict with all security check results and summary
        """
        print("Generating Opus Shropshire security report...")

        checks = {
            "network_policies": self.check_network_policies(),
            "rbac_config": self.check_rbac_config(),
            "pod_security": self.check_pod_security(),
            "key_vault_config": self.check_key_vault_config(),
        }

        all_findings = []
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

        for check_result in checks.values():
            for finding in check_result.get("findings", []):
                all_findings.append({
                    "check": check_result["check"],
                    **finding
                })
                sev = finding.get("severity", "INFO")
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

        overall_passed = all(v.get("passed", False) for v in checks.values())

        report = {
            "report_title": "Opus Shropshire Security Check Report",
            "overall_status": "PASSED" if overall_passed else "FAILED",
            "severity_summary": severity_counts,
            "checks_summary": {
                name: {"passed": result.get("passed", False)}
                for name, result in checks.items()
            },
            "all_findings": all_findings,
            "checks": checks,
            "recommendations": self._generate_recommendations(severity_counts, checks)
        }

        self.check_results = report
        return report

    def _generate_recommendations(self, severity_counts: dict, checks: dict) -> list[str]:
        """Generate actionable recommendations based on findings."""
        recommendations = []

        if severity_counts.get("CRITICAL", 0) > 0:
            recommendations.append(
                "IMMEDIATE: Address all CRITICAL findings before deploying to any environment"
            )

        if not checks.get("network_policies", {}).get("passed", True):
            recommendations.append(
                "Implement NetworkPolicy with default deny-all to restrict pod-to-pod communication"
            )

        if not checks.get("rbac_config", {}).get("passed", True):
            recommendations.append(
                "Review RBAC configuration and remove wildcard permissions"
            )

        recommendations.extend([
            "Enable Azure Defender for Containers for runtime threat detection",
            "Configure OPA Gatekeeper with the provided Rego policies",
            "Run Trivy container image scanning in CI pipeline",
            "Enable Falco for kernel-level runtime security monitoring",
            "Review and rotate Key Vault secrets on a 90-day schedule"
        ])

        return recommendations


def main():
    checker = SecurityChecker()
    report = checker.generate_security_report()
    print(json.dumps(report, indent=2, default=str))
    return 0 if report["overall_status"] == "PASSED" else 1


if __name__ == "__main__":
    sys.exit(main())
