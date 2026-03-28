"""
infra_validator.py
Infrastructure Validator for Opus Shropshire AKS IoT POC
Validates Terraform configurations, App Gateway settings, Intune policies, and security controls.
File-based validation only — no live Azure API calls.
"""

import json
import sys
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).parent.parent


class InfraValidator:
    """Validates infrastructure configuration files for Opus Shropshire biometric platform."""

    def __init__(self, repo_root: str = None):
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.results: dict[str, Any] = {}
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def validate_aks_config(self, tf_path: str = None) -> dict:
        """
        Validate AKS Terraform configuration.

        Args:
            tf_path: Path to Terraform directory (defaults to terraform/)

        Returns:
            dict with validation results
        """
        tf_dir = Path(tf_path) if tf_path else self.repo_root / "terraform"
        result = {
            "check": "aks_config",
            "passed": True,
            "findings": []
        }

        # Check main.tf exists
        main_tf = tf_dir / "main.tf"
        if not main_tf.exists():
            result["passed"] = False
            result["findings"].append({"severity": "ERROR", "message": f"main.tf not found at {main_tf}"})
            return result

        content = main_tf.read_text()

        # Check for required AKS configurations
        required_patterns = [
            ("terraform {", "Terraform block missing"),
            ("required_providers", "required_providers block missing"),
            ("azurerm", "azurerm provider not configured"),
            ("azurerm_kubernetes_cluster", "AKS cluster resource not defined"),
            ("private_cluster_enabled", "Private cluster not configured"),
            ("network_plugin", "Network plugin not configured"),
        ]

        for pattern, message in required_patterns:
            if pattern not in content:
                result["passed"] = False
                result["findings"].append({"severity": "ERROR", "message": message})

        # Check module structure
        aks_module = tf_dir / "modules" / "aks" / "main.tf"
        if not aks_module.exists():
            result["findings"].append({"severity": "WARNING", "message": "AKS module not found"})
        else:
            aks_content = aks_module.read_text()
            if "private_cluster_enabled" not in aks_content:
                result["passed"] = False
                result["findings"].append({
                    "severity": "ERROR",
                    "message": "private_cluster_enabled not set in AKS module"
                })
            if "azure_active_directory_role_based_access_control" not in aks_content and "rbac" not in aks_content.lower():
                result["findings"].append({
                    "severity": "WARNING",
                    "message": "RBAC/AAD integration not found in AKS module"
                })

        if not result["findings"]:
            result["findings"].append({"severity": "INFO", "message": "AKS configuration validation passed"})

        return result

    def validate_appgateway_config(self) -> dict:
        """
        Validate Application Gateway configuration files.

        Returns:
            dict with validation results
        """
        result = {
            "check": "appgateway_config",
            "passed": True,
            "findings": []
        }

        appgw_dir = self.repo_root / "appgateway"

        # Check backend config
        backend_config = appgw_dir / "backend-config.json"
        if not backend_config.exists():
            result["passed"] = False
            result["findings"].append({"severity": "ERROR", "message": "backend-config.json not found"})
        else:
            try:
                config = json.loads(backend_config.read_text())
                required_keys = ["backend_pool", "health_probe", "routing_rules", "waf_policy"]
                for key in required_keys:
                    if key not in config:
                        result["passed"] = False
                        result["findings"].append({
                            "severity": "ERROR",
                            "message": f"backend-config.json missing required key: {key}"
                        })

                # Validate health probe uses HTTPS
                if "health_probe" in config:
                    probe = config["health_probe"]
                    if probe.get("protocol", "").lower() != "https":
                        result["findings"].append({
                            "severity": "WARNING",
                            "message": "Health probe should use HTTPS protocol"
                        })
            except json.JSONDecodeError as e:
                result["passed"] = False
                result["findings"].append({"severity": "ERROR", "message": f"backend-config.json invalid JSON: {e}"})

        # Check Front Door config
        frontdoor_config = appgw_dir / "frontdoor-config.json"
        if not frontdoor_config.exists():
            result["passed"] = False
            result["findings"].append({"severity": "ERROR", "message": "frontdoor-config.json not found"})
        else:
            try:
                config = json.loads(frontdoor_config.read_text())
                required_keys = ["front_door_name", "routing_rules", "waf_policy"]
                for key in required_keys:
                    if key not in config:
                        result["passed"] = False
                        result["findings"].append({
                            "severity": "ERROR",
                            "message": f"frontdoor-config.json missing key: {key}"
                        })

                if config.get("waf_policy") != "enabled":
                    result["findings"].append({
                        "severity": "WARNING",
                        "message": "Front Door WAF policy is not enabled"
                    })

                if config.get("caching") != "disabled":
                    result["findings"].append({
                        "severity": "WARNING",
                        "message": "Front Door caching should be disabled for biometric API"
                    })
            except json.JSONDecodeError as e:
                result["passed"] = False
                result["findings"].append({"severity": "ERROR", "message": f"frontdoor-config.json invalid JSON: {e}"})

        if not any(f["severity"] == "ERROR" for f in result["findings"]):
            result["findings"].append({"severity": "INFO", "message": "App Gateway configuration validation passed"})

        return result

    def validate_intune_policies(self) -> dict:
        """
        Validate Intune device management policy files.

        Returns:
            dict with validation results
        """
        result = {
            "check": "intune_policies",
            "passed": True,
            "findings": []
        }

        intune_dir = self.repo_root / "intune"
        required_files = [
            "device-compliance-policy.json",
            "update-ring-policy.json",
            "configuration-profile.json"
        ]

        for filename in required_files:
            filepath = intune_dir / filename
            if not filepath.exists():
                result["passed"] = False
                result["findings"].append({
                    "severity": "ERROR",
                    "message": f"Intune policy file not found: {filename}"
                })
                continue

            try:
                policy = json.loads(filepath.read_text())

                if filename == "device-compliance-policy.json":
                    settings = policy.get("settings", {})
                    security_checks = {
                        "bitLockerEnabled": "BitLocker encryption required",
                        "secureBootEnabled": "Secure Boot required",
                        "tpmRequired": "TPM required",
                        "storageRequireDeviceEncryption": "Storage encryption required"
                    }
                    for setting_key, description in security_checks.items():
                        if not settings.get(setting_key, False):
                            result["findings"].append({
                                "severity": "WARNING",
                                "message": f"Compliance policy: {description} is not enforced ({setting_key})"
                            })

                elif filename == "update-ring-policy.json":
                    settings = policy.get("settings", {})
                    if not settings.get("qualityUpdatesDeferralPeriodInDays"):
                        result["findings"].append({
                            "severity": "WARNING",
                            "message": "Update ring: quality update deferral period not set"
                        })

            except json.JSONDecodeError as e:
                result["passed"] = False
                result["findings"].append({
                    "severity": "ERROR",
                    "message": f"{filename} contains invalid JSON: {e}"
                })

        if not any(f["severity"] == "ERROR" for f in result["findings"]):
            result["findings"].append({"severity": "INFO", "message": "Intune policy validation passed"})

        return result

    def validate_security_controls(self) -> dict:
        """
        Validate security controls including OPA policies, hardening scripts, and network policies.

        Returns:
            dict with validation results
        """
        result = {
            "check": "security_controls",
            "passed": True,
            "findings": []
        }

        # Check OPA policy
        opa_policy = self.repo_root / "security" / "policies" / "opa-biometric-policy.rego"
        if not opa_policy.exists():
            result["passed"] = False
            result["findings"].append({
                "severity": "ERROR",
                "message": "OPA Rego policy not found"
            })
        else:
            content = opa_policy.read_text()
            required_rules = ["deny", "biometric-platform", "privileged"]
            for rule in required_rules:
                if rule not in content:
                    result["findings"].append({
                        "severity": "WARNING",
                        "message": f"OPA policy may be missing rule/reference: {rule}"
                    })

        # Check network policies
        network_policy = self.repo_root / "k8s" / "network-policy.yaml"
        if not network_policy.exists():
            result["passed"] = False
            result["findings"].append({
                "severity": "ERROR",
                "message": "Kubernetes NetworkPolicy not found"
            })
        else:
            content = network_policy.read_text()
            if "deny" not in content.lower() and "policyTypes" not in content:
                result["findings"].append({
                    "severity": "WARNING",
                    "message": "Network policy may not have deny-all default rule"
                })

        # Check hardening script
        hardening_script = self.repo_root / "security" / "hardening" / "linux-hardening.sh"
        if not hardening_script.exists():
            result["found_warnings"] = True
            result["findings"].append({
                "severity": "WARNING",
                "message": "Linux hardening script not found"
            })
        else:
            content = hardening_script.read_text()
            if "auditd" not in content:
                result["findings"].append({
                    "severity": "WARNING",
                    "message": "Hardening script does not configure auditd"
                })

        if not any(f["severity"] == "ERROR" for f in result["findings"]):
            result["findings"].append({"severity": "INFO", "message": "Security controls validation passed"})

        return result

    def run_all_validations(self) -> dict:
        """
        Run all validation checks and return a consolidated report.

        Returns:
            dict with all validation results and overall pass/fail status
        """
        print("Running Opus Shropshire infrastructure validations...")

        validations = {
            "aks_config": self.validate_aks_config(),
            "appgateway_config": self.validate_appgateway_config(),
            "intune_policies": self.validate_intune_policies(),
            "security_controls": self.validate_security_controls(),
        }

        all_passed = all(v.get("passed", False) for v in validations.values())
        total_errors = sum(
            len([f for f in v.get("findings", []) if f.get("severity") == "ERROR"])
            for v in validations.values()
        )
        total_warnings = sum(
            len([f for f in v.get("findings", []) if f.get("severity") == "WARNING"])
            for v in validations.values()
        )

        report = {
            "overall_status": "PASSED" if all_passed else "FAILED",
            "total_errors": total_errors,
            "total_warnings": total_warnings,
            "validations": validations,
            "summary": {
                "checks_passed": sum(1 for v in validations.values() if v.get("passed", False)),
                "checks_failed": sum(1 for v in validations.values() if not v.get("passed", False)),
                "total_checks": len(validations)
            }
        }

        self.results = report
        return report


def main():
    validator = InfraValidator()
    report = validator.run_all_validations()
    print(json.dumps(report, indent=2, default=str))
    return 0 if report["overall_status"] == "PASSED" else 1


if __name__ == "__main__":
    sys.exit(main())
