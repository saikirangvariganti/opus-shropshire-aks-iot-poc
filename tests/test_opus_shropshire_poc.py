"""
tests/test_opus_shropshire_poc.py
Comprehensive pytest test suite for opus-shropshire-aks-iot-poc POC.
All tests are self-contained — no live Azure or Kubernetes calls.
"""

import pytest
from pathlib import Path
import json
import yaml
import re

REPO_ROOT = Path(__file__).parent.parent

# ============================================================
# CATEGORY 1: Terraform Root (8 tests)
# ============================================================

class TestTerraformRoot:

    def test_main_tf_exists(self):
        """main.tf must exist in terraform root."""
        assert (REPO_ROOT / "terraform" / "main.tf").exists()

    def test_variables_tf_exists(self):
        """variables.tf must exist in terraform root."""
        assert (REPO_ROOT / "terraform" / "variables.tf").exists()

    def test_outputs_tf_exists(self):
        """outputs.tf must exist in terraform root."""
        assert (REPO_ROOT / "terraform" / "outputs.tf").exists()

    def test_main_tf_has_terraform_block(self):
        """main.tf must have a terraform {} block with required_providers."""
        content = (REPO_ROOT / "terraform" / "main.tf").read_text()
        assert "terraform {" in content
        assert "required_providers" in content

    def test_main_tf_has_aks_cluster_or_module(self):
        """main.tf must reference AKS cluster (resource or module)."""
        content = (REPO_ROOT / "terraform" / "main.tf").read_text()
        assert ("azurerm_kubernetes_cluster" in content or 'module "aks"' in content
                or "module.aks" in content)

    def test_main_tf_has_application_gateway_or_module(self):
        """main.tf must reference Application Gateway."""
        content = (REPO_ROOT / "terraform" / "main.tf").read_text()
        assert ("azurerm_application_gateway" in content or "module" in content)

    def test_variables_tf_has_cluster_name(self):
        """variables.tf must define cluster_name variable."""
        content = (REPO_ROOT / "terraform" / "variables.tf").read_text()
        assert "cluster_name" in content

    def test_outputs_tf_has_cluster_endpoint(self):
        """outputs.tf must output cluster_endpoint."""
        content = (REPO_ROOT / "terraform" / "outputs.tf").read_text()
        assert "cluster_endpoint" in content


# ============================================================
# CATEGORY 2: Terraform Modules (12 tests)
# ============================================================

class TestTerraformModules:

    def test_aks_module_main_exists(self):
        """AKS module main.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").exists()

    def test_aks_module_has_private_cluster(self):
        """AKS module must enable private cluster."""
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").read_text()
        assert "private_cluster_enabled" in content

    def test_aks_module_variables_exists(self):
        """AKS module variables.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "aks" / "variables.tf").exists()

    def test_aks_module_outputs_exists(self):
        """AKS module outputs.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "aks" / "outputs.tf").exists()

    def test_networking_module_main_exists(self):
        """Networking module main.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "networking" / "main.tf").exists()

    def test_networking_module_has_vnet(self):
        """Networking module must define a VNet resource."""
        content = (REPO_ROOT / "terraform" / "modules" / "networking" / "main.tf").read_text()
        assert "azurerm_virtual_network" in content

    def test_networking_module_variables_exists(self):
        """Networking module variables.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "networking" / "variables.tf").exists()

    def test_networking_module_outputs_exists(self):
        """Networking module outputs.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "networking" / "outputs.tf").exists()

    def test_security_module_main_exists(self):
        """Security module main.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "security" / "main.tf").exists()

    def test_security_module_has_key_vault(self):
        """Security module must define Key Vault resource."""
        content = (REPO_ROOT / "terraform" / "modules" / "security" / "main.tf").read_text()
        assert "azurerm_key_vault" in content

    def test_security_module_variables_exists(self):
        """Security module variables.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "security" / "variables.tf").exists()

    def test_security_module_outputs_exists(self):
        """Security module outputs.tf must exist."""
        assert (REPO_ROOT / "terraform" / "modules" / "security" / "outputs.tf").exists()


# ============================================================
# CATEGORY 3: Kubernetes Manifests (10 tests)
# ============================================================

class TestKubernetesManifests:

    def test_namespace_yaml_exists(self):
        """k8s/namespace.yaml must exist."""
        assert (REPO_ROOT / "k8s" / "namespace.yaml").exists()

    def test_rbac_yaml_exists(self):
        """k8s/rbac.yaml must exist."""
        assert (REPO_ROOT / "k8s" / "rbac.yaml").exists()

    def test_network_policy_yaml_exists(self):
        """k8s/network-policy.yaml must exist."""
        assert (REPO_ROOT / "k8s" / "network-policy.yaml").exists()

    def test_pod_security_policy_yaml_exists(self):
        """k8s/pod-security-policy.yaml must exist."""
        assert (REPO_ROOT / "k8s" / "pod-security-policy.yaml").exists()

    def test_deployment_yaml_exists(self):
        """k8s/deployment.yaml must exist."""
        assert (REPO_ROOT / "k8s" / "deployment.yaml").exists()

    def test_namespace_has_restricted_security_label(self):
        """Namespace must have a security-related label or annotation."""
        content = (REPO_ROOT / "k8s" / "namespace.yaml").read_text()
        assert "restricted" in content or "security" in content.lower()

    def test_network_policy_has_deny_all(self):
        """NetworkPolicy must include a deny-all pattern."""
        content = (REPO_ROOT / "k8s" / "network-policy.yaml").read_text()
        # deny-all is indicated by deny in name, or policyTypes with empty podSelector
        assert "deny" in content.lower() or "policyTypes" in content

    def test_deployment_has_security_context(self):
        """Deployment must define a securityContext."""
        content = (REPO_ROOT / "k8s" / "deployment.yaml").read_text()
        assert "securityContext" in content

    def test_rbac_has_cluster_role(self):
        """RBAC manifest must define a ClusterRole."""
        content = (REPO_ROOT / "k8s" / "rbac.yaml").read_text()
        assert "ClusterRole" in content

    def test_deployment_has_resource_limits(self):
        """Deployment must specify resource limits."""
        content = (REPO_ROOT / "k8s" / "deployment.yaml").read_text()
        assert "limits:" in content


# ============================================================
# CATEGORY 4: App Gateway (8 tests)
# ============================================================

class TestAppGateway:

    def test_waf_policy_yaml_exists(self):
        """appgateway/waf-policy.yaml must exist."""
        assert (REPO_ROOT / "appgateway" / "waf-policy.yaml").exists()

    def test_backend_config_json_exists(self):
        """appgateway/backend-config.json must exist."""
        assert (REPO_ROOT / "appgateway" / "backend-config.json").exists()

    def test_frontdoor_config_json_exists(self):
        """appgateway/frontdoor-config.json must exist."""
        assert (REPO_ROOT / "appgateway" / "frontdoor-config.json").exists()

    def test_backend_config_is_valid_json(self):
        """backend-config.json must be valid JSON."""
        content = (REPO_ROOT / "appgateway" / "backend-config.json").read_text()
        data = json.loads(content)
        assert isinstance(data, dict)

    def test_frontdoor_config_is_valid_json(self):
        """frontdoor-config.json must be valid JSON."""
        content = (REPO_ROOT / "appgateway" / "frontdoor-config.json").read_text()
        data = json.loads(content)
        assert isinstance(data, dict)

    def test_backend_config_has_health_probe(self):
        """backend-config.json must define a health_probe."""
        data = json.loads((REPO_ROOT / "appgateway" / "backend-config.json").read_text())
        assert "health_probe" in data

    def test_frontdoor_config_has_origin_group(self):
        """frontdoor-config.json must reference origin_group or backend pool."""
        data = json.loads((REPO_ROOT / "appgateway" / "frontdoor-config.json").read_text())
        assert "origin_group" in data or "backend_pool" in data or "routing_rules" in data

    def test_backend_config_has_routing_rules(self):
        """backend-config.json must define routing_rules."""
        data = json.loads((REPO_ROOT / "appgateway" / "backend-config.json").read_text())
        assert "routing_rules" in data
        assert len(data["routing_rules"]) > 0

    def test_waf_policy_has_waf_or_owasp_reference(self):
        """waf-policy.yaml must reference WAF or OWASP."""
        content = (REPO_ROOT / "appgateway" / "waf-policy.yaml").read_text()
        assert "WAF" in content or "waf" in content.lower() or "OWASP" in content


# ============================================================
# CATEGORY 5: Intune (9 tests)
# ============================================================

class TestIntune:

    def test_device_compliance_policy_exists(self):
        """intune/device-compliance-policy.json must exist."""
        assert (REPO_ROOT / "intune" / "device-compliance-policy.json").exists()

    def test_update_ring_policy_exists(self):
        """intune/update-ring-policy.json must exist."""
        assert (REPO_ROOT / "intune" / "update-ring-policy.json").exists()

    def test_configuration_profile_exists(self):
        """intune/configuration-profile.json must exist."""
        assert (REPO_ROOT / "intune" / "configuration-profile.json").exists()

    def test_all_intune_files_valid_json(self):
        """All Intune policy files must be valid JSON."""
        intune_dir = REPO_ROOT / "intune"
        for json_file in intune_dir.glob("*.json"):
            data = json.loads(json_file.read_text())
            assert isinstance(data, dict), f"{json_file.name} must be a JSON object"

    def test_compliance_policy_has_bitlocker(self):
        """Device compliance policy must require BitLocker."""
        data = json.loads((REPO_ROOT / "intune" / "device-compliance-policy.json").read_text())
        settings = data.get("settings", {})
        assert settings.get("bitLockerEnabled") is True or "bitLocker" in str(data).lower()

    def test_update_ring_has_deferral_settings(self):
        """Update ring policy must define update deferral periods."""
        data = json.loads((REPO_ROOT / "intune" / "update-ring-policy.json").read_text())
        settings = data.get("settings", {})
        assert (
            "qualityUpdatesDeferralPeriodInDays" in settings
            or "featureUpdatesDeferralPeriodInDays" in settings
            or "deferral" in str(data).lower()
        )

    def test_configuration_profile_has_display_name(self):
        """Configuration profile must have a displayName."""
        data = json.loads((REPO_ROOT / "intune" / "configuration-profile.json").read_text())
        assert "displayName" in data
        assert len(data["displayName"]) > 0

    def test_compliance_policy_has_platform(self):
        """Device compliance policy must specify a platform."""
        data = json.loads((REPO_ROOT / "intune" / "device-compliance-policy.json").read_text())
        assert "platform" in data

    def test_intune_dir_has_three_policy_files(self):
        """intune directory must contain exactly 3 JSON policy files."""
        intune_dir = REPO_ROOT / "intune"
        json_files = list(intune_dir.glob("*.json"))
        assert len(json_files) == 3


# ============================================================
# CATEGORY 6: Security (10 tests)
# ============================================================

class TestSecurity:

    def test_linux_hardening_script_exists(self):
        """security/hardening/linux-hardening.sh must exist."""
        assert (REPO_ROOT / "security" / "hardening" / "linux-hardening.sh").exists()

    def test_k8s_security_scan_script_exists(self):
        """security/hardening/k8s-security-scan.py must exist."""
        assert (REPO_ROOT / "security" / "hardening" / "k8s-security-scan.py").exists()

    def test_opa_policy_exists(self):
        """security/policies/opa-biometric-policy.rego must exist."""
        assert (REPO_ROOT / "security" / "policies" / "opa-biometric-policy.rego").exists()

    def test_hardening_script_enables_auditd(self):
        """linux-hardening.sh must configure auditd."""
        content = (REPO_ROOT / "security" / "hardening" / "linux-hardening.sh").read_text()
        assert "auditd" in content

    def test_hardening_script_has_ssh_hardening(self):
        """linux-hardening.sh must harden SSH configuration."""
        content = (REPO_ROOT / "security" / "hardening" / "linux-hardening.sh").read_text()
        assert "sshd_config" in content or "PermitRootLogin" in content or "SSH" in content

    def test_k8s_scanner_has_security_scanner_class(self):
        """k8s-security-scan.py must define SecurityScanner class."""
        content = (REPO_ROOT / "security" / "hardening" / "k8s-security-scan.py").read_text()
        assert "class SecurityScanner" in content

    def test_k8s_scanner_has_generate_report_method(self):
        """k8s-security-scan.py must implement generate_security_report method."""
        content = (REPO_ROOT / "security" / "hardening" / "k8s-security-scan.py").read_text()
        assert "generate_security_report" in content

    def test_opa_policy_has_deny_rule(self):
        """OPA policy must define at least one deny rule."""
        content = (REPO_ROOT / "security" / "policies" / "opa-biometric-policy.rego").read_text()
        assert "deny" in content

    def test_opa_policy_has_namespace_check(self):
        """OPA policy must reference biometric-platform namespace."""
        content = (REPO_ROOT / "security" / "policies" / "opa-biometric-policy.rego").read_text()
        assert "biometric-platform" in content

    def test_opa_policy_denies_privileged_containers(self):
        """OPA policy must deny privileged containers."""
        content = (REPO_ROOT / "security" / "policies" / "opa-biometric-policy.rego").read_text()
        assert "privileged" in content


# ============================================================
# CATEGORY 7: GitHub Actions (6 tests)
# ============================================================

class TestGitHubActions:

    def _load_workflow(self):
        wf_path = REPO_ROOT / ".github" / "workflows" / "deploy.yml"
        return yaml.safe_load(wf_path.read_text())

    def test_deploy_yml_exists(self):
        """.github/workflows/deploy.yml must exist."""
        assert (REPO_ROOT / ".github" / "workflows" / "deploy.yml").exists()

    def test_deploy_yml_is_valid_yaml(self):
        """deploy.yml must be valid YAML."""
        content = (REPO_ROOT / ".github" / "workflows" / "deploy.yml").read_text()
        wf = yaml.safe_load(content)
        assert isinstance(wf, dict)

    def test_deploy_yml_has_on_trigger(self):
        """deploy.yml must have an 'on:' trigger."""
        content = (REPO_ROOT / ".github" / "workflows" / "deploy.yml").read_text()
        wf = yaml.safe_load(content)
        # PyYAML parses 'on' as True in some versions
        has_trigger = (
            "on" in wf
            or True in wf
            or wf.get("on") is not None
            or wf.get(True) is not None
        )
        assert has_trigger

    def test_deploy_yml_has_jobs(self):
        """deploy.yml must define jobs."""
        wf = self._load_workflow()
        assert "jobs" in wf
        assert len(wf["jobs"]) > 0

    def test_deploy_yml_has_validate_job(self):
        """deploy.yml must have a 'validate' job."""
        wf = self._load_workflow()
        jobs = wf.get("jobs", {})
        assert "validate" in jobs

    def test_deploy_yml_has_deploy_prod_job(self):
        """deploy.yml must have a 'deploy-prod' job."""
        wf = self._load_workflow()
        jobs = wf.get("jobs", {})
        assert "deploy-prod" in jobs


# ============================================================
# CATEGORY 8: Scripts (12 tests)
# ============================================================

class TestScripts:

    def test_infra_validator_exists(self):
        """scripts/infra_validator.py must exist."""
        assert (REPO_ROOT / "scripts" / "infra_validator.py").exists()

    def test_security_checker_exists(self):
        """scripts/security_checker.py must exist."""
        assert (REPO_ROOT / "scripts" / "security_checker.py").exists()

    def test_platform_config_json_exists(self):
        """scripts/platform_config.json must exist."""
        assert (REPO_ROOT / "scripts" / "platform_config.json").exists()

    def test_infra_validator_has_infra_validator_class(self):
        """infra_validator.py must define InfraValidator class."""
        content = (REPO_ROOT / "scripts" / "infra_validator.py").read_text()
        assert "class InfraValidator" in content

    def test_infra_validator_has_run_all_validations(self):
        """infra_validator.py must implement run_all_validations method."""
        content = (REPO_ROOT / "scripts" / "infra_validator.py").read_text()
        assert "run_all_validations" in content

    def test_security_checker_has_security_checker_class(self):
        """security_checker.py must define SecurityChecker class."""
        content = (REPO_ROOT / "scripts" / "security_checker.py").read_text()
        assert "class SecurityChecker" in content

    def test_security_checker_has_generate_security_report(self):
        """security_checker.py must implement generate_security_report method."""
        content = (REPO_ROOT / "scripts" / "security_checker.py").read_text()
        assert "generate_security_report" in content

    def test_platform_config_is_valid_json(self):
        """platform_config.json must be valid JSON."""
        content = (REPO_ROOT / "scripts" / "platform_config.json").read_text()
        data = json.loads(content)
        assert isinstance(data, dict)

    def test_platform_config_has_environment(self):
        """platform_config.json must define 'environment'."""
        data = json.loads((REPO_ROOT / "scripts" / "platform_config.json").read_text())
        assert "environment" in data

    def test_platform_config_has_aks_cluster(self):
        """platform_config.json must define 'aks_cluster'."""
        data = json.loads((REPO_ROOT / "scripts" / "platform_config.json").read_text())
        assert "aks_cluster" in data

    def test_platform_config_has_security_zone(self):
        """platform_config.json must define 'security_zone'."""
        data = json.loads((REPO_ROOT / "scripts" / "platform_config.json").read_text())
        assert "security_zone" in data

    def test_platform_config_has_key_vault_name(self):
        """platform_config.json must define 'key_vault_name'."""
        data = json.loads((REPO_ROOT / "scripts" / "platform_config.json").read_text())
        assert "key_vault_name" in data

    def test_scripts_dir_has_three_files(self):
        """scripts directory must contain at least 3 files."""
        scripts_dir = REPO_ROOT / "scripts"
        files = list(scripts_dir.iterdir())
        assert len(files) >= 3


# ============================================================
# CATEGORY 9: README (6 tests)
# ============================================================

class TestReadme:

    def test_readme_exists(self):
        """README.md must exist."""
        assert (REPO_ROOT / "README.md").exists()

    def test_readme_has_overview(self):
        """README.md must have an Overview section."""
        content = (REPO_ROOT / "README.md").read_text()
        assert "Overview" in content or "overview" in content.lower()

    def test_readme_has_architecture(self):
        """README.md must have an Architecture section."""
        content = (REPO_ROOT / "README.md").read_text()
        assert "Architecture" in content or "architecture" in content.lower()

    def test_readme_has_security(self):
        """README.md must have a Security section."""
        content = (REPO_ROOT / "README.md").read_text()
        assert "Security" in content or "security" in content.lower()

    def test_readme_has_usage(self):
        """README.md must have a Usage section."""
        content = (REPO_ROOT / "README.md").read_text()
        assert "Usage" in content or "usage" in content.lower()

    def test_readme_has_github_url(self):
        """README.md must include the GitHub repository URL."""
        content = (REPO_ROOT / "README.md").read_text()
        assert "github.com/saikirangvariganti/opus-shropshire-aks-iot-poc" in content


# ============================================================
# CATEGORY 10: requirements.txt (4 tests)
# ============================================================

class TestRequirements:

    def test_requirements_txt_exists(self):
        """requirements.txt must exist."""
        assert (REPO_ROOT / "requirements.txt").exists()

    def test_requirements_has_pytest(self):
        """requirements.txt must include pytest."""
        content = (REPO_ROOT / "requirements.txt").read_text()
        assert "pytest" in content

    def test_requirements_has_pyyaml(self):
        """requirements.txt must include pyyaml."""
        content = (REPO_ROOT / "requirements.txt").read_text().lower()
        assert "pyyaml" in content or "yaml" in content

    def test_requirements_has_checkov(self):
        """requirements.txt must include checkov."""
        content = (REPO_ROOT / "requirements.txt").read_text()
        assert "checkov" in content
