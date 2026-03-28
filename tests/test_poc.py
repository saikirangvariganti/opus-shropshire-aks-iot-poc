"""
tests/test_poc.py
Comprehensive pytest test suite for opus-shropshire-aks-iot-poc POC.
All tests are self-contained — no live Azure, Kubernetes, or cloud SDK calls.
Target: 90+ passing tests.
"""

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).parent.parent


# ============================================================
# Helper: load YAML handling PyYAML 'on:' → True key issue
# ============================================================

def load_yaml_file(path):
    """Load a YAML file safely, returning all documents as a list."""
    content = path.read_text(encoding="utf-8")
    return list(yaml.safe_load_all(content))


def load_yaml_single(path):
    """Load the first document from a YAML file."""
    content = path.read_text(encoding="utf-8")
    return yaml.safe_load(content)


def get_pipeline_triggers(pipeline_yaml):
    """Extract the 'on:' trigger block from a GitHub Actions workflow dict."""
    return pipeline_yaml.get("on", pipeline_yaml.get(True, {}))


# ============================================================
# SECTION 1: File Existence — Terraform Root (8 tests)
# ============================================================

class TestTerraformRootExists:

    def test_terraform_main_tf_exists(self):
        assert (REPO_ROOT / "terraform" / "main.tf").exists()

    def test_terraform_variables_tf_exists(self):
        assert (REPO_ROOT / "terraform" / "variables.tf").exists()

    def test_terraform_outputs_tf_exists(self):
        assert (REPO_ROOT / "terraform" / "outputs.tf").exists()

    def test_terraform_modules_dir_exists(self):
        assert (REPO_ROOT / "terraform" / "modules").is_dir()

    def test_terraform_aks_module_dir_exists(self):
        assert (REPO_ROOT / "terraform" / "modules" / "aks").is_dir()

    def test_terraform_networking_module_dir_exists(self):
        assert (REPO_ROOT / "terraform" / "modules" / "networking").is_dir()

    def test_terraform_security_module_dir_exists(self):
        assert (REPO_ROOT / "terraform" / "modules" / "security").is_dir()

    def test_terraform_root_has_three_main_files(self):
        tf_root = REPO_ROOT / "terraform"
        tf_files = list(tf_root.glob("*.tf"))
        assert len(tf_files) >= 3


# ============================================================
# SECTION 2: Terraform Root Content (10 tests)
# ============================================================

class TestTerraformRootContent:

    def test_main_tf_has_terraform_block(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert "terraform {" in content

    def test_main_tf_has_required_providers(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert "required_providers" in content

    def test_main_tf_uses_azurerm_provider(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert "azurerm" in content

    def test_main_tf_references_aks_module(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert 'module "aks"' in content or "azurerm_kubernetes_cluster" in content

    def test_main_tf_references_networking_module(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert 'module "networking"' in content

    def test_main_tf_references_security_module(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert 'module "security"' in content

    def test_main_tf_has_application_gateway(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert "azurerm_application_gateway" in content

    def test_main_tf_has_front_door(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert "azurerm_frontdoor" in content

    def test_main_tf_has_opus_shropshire_tags(self):
        content = (REPO_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
        assert "opus-shropshire" in content

    def test_variables_tf_has_environment_variable(self):
        content = (REPO_ROOT / "terraform" / "variables.tf").read_text(encoding="utf-8")
        assert 'variable "environment"' in content

    def test_variables_tf_has_location_variable(self):
        content = (REPO_ROOT / "terraform" / "variables.tf").read_text(encoding="utf-8")
        assert 'variable "location"' in content

    def test_variables_tf_has_cluster_name_variable(self):
        content = (REPO_ROOT / "terraform" / "variables.tf").read_text(encoding="utf-8")
        assert 'variable "cluster_name"' in content

    def test_variables_tf_has_node_count_variable(self):
        content = (REPO_ROOT / "terraform" / "variables.tf").read_text(encoding="utf-8")
        assert 'variable "node_count"' in content

    def test_outputs_tf_has_cluster_endpoint(self):
        content = (REPO_ROOT / "terraform" / "outputs.tf").read_text(encoding="utf-8")
        assert "cluster_endpoint" in content

    def test_outputs_tf_has_key_vault_uri(self):
        content = (REPO_ROOT / "terraform" / "outputs.tf").read_text(encoding="utf-8")
        assert "key_vault_uri" in content

    def test_outputs_tf_has_resource_group_name(self):
        content = (REPO_ROOT / "terraform" / "outputs.tf").read_text(encoding="utf-8")
        assert "resource_group_name" in content


# ============================================================
# SECTION 3: Terraform AKS Module (8 tests)
# ============================================================

class TestTerraformAKSModule:

    def test_aks_module_main_tf_exists(self):
        assert (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").exists()

    def test_aks_module_variables_tf_exists(self):
        assert (REPO_ROOT / "terraform" / "modules" / "aks" / "variables.tf").exists()

    def test_aks_module_outputs_tf_exists(self):
        assert (REPO_ROOT / "terraform" / "modules" / "aks" / "outputs.tf").exists()

    def test_aks_module_enables_private_cluster(self):
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").read_text(encoding="utf-8")
        assert "private_cluster_enabled" in content

    def test_aks_module_has_azure_cni(self):
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").read_text(encoding="utf-8")
        assert "network_plugin" in content
        assert "azure" in content

    def test_aks_module_has_rbac(self):
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").read_text(encoding="utf-8")
        assert "azure_active_directory_role_based_access_control" in content or "rbac" in content.lower()

    def test_aks_module_has_log_analytics(self):
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").read_text(encoding="utf-8")
        assert "log_analytics" in content.lower()

    def test_aks_module_outputs_cluster_id(self):
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "outputs.tf").read_text(encoding="utf-8")
        assert "cluster_id" in content

    def test_aks_module_variables_has_cluster_name(self):
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "variables.tf").read_text(encoding="utf-8")
        assert 'variable "cluster_name"' in content

    def test_aks_module_has_keyvault_secrets_provider(self):
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").read_text(encoding="utf-8")
        assert "key_vault_secrets_provider" in content

    def test_aks_module_has_biometric_node_pool(self):
        content = (REPO_ROOT / "terraform" / "modules" / "aks" / "main.tf").read_text(encoding="utf-8")
        assert "biometric" in content


# ============================================================
# SECTION 4: Terraform Networking Module (6 tests)
# ============================================================

class TestTerraformNetworkingModule:

    def test_networking_main_tf_exists(self):
        assert (REPO_ROOT / "terraform" / "modules" / "networking" / "main.tf").exists()

    def test_networking_has_virtual_network(self):
        content = (REPO_ROOT / "terraform" / "modules" / "networking" / "main.tf").read_text(encoding="utf-8")
        assert "azurerm_virtual_network" in content

    def test_networking_has_aks_subnet(self):
        content = (REPO_ROOT / "terraform" / "modules" / "networking" / "main.tf").read_text(encoding="utf-8")
        assert "aks-subnet" in content or "azurerm_subnet" in content

    def test_networking_has_nsg(self):
        content = (REPO_ROOT / "terraform" / "modules" / "networking" / "main.tf").read_text(encoding="utf-8")
        assert "azurerm_network_security_group" in content

    def test_networking_outputs_aks_subnet_id(self):
        content = (REPO_ROOT / "terraform" / "modules" / "networking" / "outputs.tf").read_text(encoding="utf-8")
        assert "aks_subnet_id" in content

    def test_networking_variables_has_vnet_address_space(self):
        content = (REPO_ROOT / "terraform" / "modules" / "networking" / "variables.tf").read_text(encoding="utf-8")
        assert "vnet_address_space" in content


# ============================================================
# SECTION 5: Terraform Security Module (7 tests)
# ============================================================

class TestTerraformSecurityModule:

    def test_security_main_tf_exists(self):
        assert (REPO_ROOT / "terraform" / "modules" / "security" / "main.tf").exists()

    def test_security_has_key_vault(self):
        content = (REPO_ROOT / "terraform" / "modules" / "security" / "main.tf").read_text(encoding="utf-8")
        assert "azurerm_key_vault" in content

    def test_security_key_vault_has_purge_protection(self):
        content = (REPO_ROOT / "terraform" / "modules" / "security" / "main.tf").read_text(encoding="utf-8")
        assert "purge_protection_enabled" in content

    def test_security_key_vault_has_soft_delete(self):
        content = (REPO_ROOT / "terraform" / "modules" / "security" / "main.tf").read_text(encoding="utf-8")
        assert "soft_delete_retention_days" in content

    def test_security_has_private_endpoint(self):
        content = (REPO_ROOT / "terraform" / "modules" / "security" / "main.tf").read_text(encoding="utf-8")
        assert "azurerm_private_endpoint" in content

    def test_security_has_managed_identity(self):
        content = (REPO_ROOT / "terraform" / "modules" / "security" / "main.tf").read_text(encoding="utf-8")
        assert "azurerm_user_assigned_identity" in content

    def test_security_outputs_key_vault_id(self):
        content = (REPO_ROOT / "terraform" / "modules" / "security" / "outputs.tf").read_text(encoding="utf-8")
        assert "key_vault_id" in content

    def test_security_outputs_managed_identity_id(self):
        content = (REPO_ROOT / "terraform" / "modules" / "security" / "outputs.tf").read_text(encoding="utf-8")
        assert "managed_identity_id" in content


# ============================================================
# SECTION 6: Kubernetes Manifests — File Existence (5 tests)
# ============================================================

class TestK8sFilesExist:

    def test_namespace_yaml_exists(self):
        assert (REPO_ROOT / "k8s" / "namespace.yaml").exists()

    def test_deployment_yaml_exists(self):
        assert (REPO_ROOT / "k8s" / "deployment.yaml").exists()

    def test_network_policy_yaml_exists(self):
        assert (REPO_ROOT / "k8s" / "network-policy.yaml").exists()

    def test_rbac_yaml_exists(self):
        assert (REPO_ROOT / "k8s" / "rbac.yaml").exists()

    def test_pod_security_policy_yaml_exists(self):
        assert (REPO_ROOT / "k8s" / "pod-security-policy.yaml").exists()


# ============================================================
# SECTION 7: Kubernetes Manifests — YAML Validity (5 tests)
# ============================================================

class TestK8sYAMLValidity:

    def test_namespace_yaml_is_valid(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "namespace.yaml")
        assert all(isinstance(d, dict) for d in docs if d is not None)

    def test_deployment_yaml_is_valid(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "deployment.yaml")
        assert all(isinstance(d, dict) for d in docs if d is not None)

    def test_network_policy_yaml_is_valid(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "network-policy.yaml")
        assert all(isinstance(d, dict) for d in docs if d is not None)

    def test_rbac_yaml_is_valid(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "rbac.yaml")
        assert all(isinstance(d, dict) for d in docs if d is not None)

    def test_pod_security_policy_yaml_is_valid(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "pod-security-policy.yaml")
        assert all(isinstance(d, dict) for d in docs if d is not None)


# ============================================================
# SECTION 8: Kubernetes Deployment Content (12 tests)
# ============================================================

class TestK8sDeploymentContent:

    def _get_deployment_doc(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "deployment.yaml")
        for doc in docs:
            if isinstance(doc, dict) and doc.get("kind") == "Deployment":
                return doc
        return None

    def test_deployment_kind_is_deployment(self):
        doc = self._get_deployment_doc()
        assert doc is not None

    def test_deployment_namespace_is_biometric_platform(self):
        doc = self._get_deployment_doc()
        assert doc["metadata"]["namespace"] == "biometric-platform"

    def test_deployment_has_three_replicas(self):
        doc = self._get_deployment_doc()
        assert doc["spec"]["replicas"] == 3

    def test_deployment_pod_security_run_as_non_root(self):
        doc = self._get_deployment_doc()
        pod_sc = doc["spec"]["template"]["spec"]["securityContext"]
        assert pod_sc.get("runAsNonRoot") is True

    def test_deployment_pod_security_run_as_user_nonzero(self):
        doc = self._get_deployment_doc()
        pod_sc = doc["spec"]["template"]["spec"]["securityContext"]
        assert pod_sc.get("runAsUser", 0) > 0

    def test_deployment_container_read_only_root_filesystem(self):
        doc = self._get_deployment_doc()
        containers = doc["spec"]["template"]["spec"]["containers"]
        for c in containers:
            assert c["securityContext"].get("readOnlyRootFilesystem") is True, \
                f"Container {c['name']} missing readOnlyRootFilesystem"

    def test_deployment_container_no_privilege_escalation(self):
        doc = self._get_deployment_doc()
        containers = doc["spec"]["template"]["spec"]["containers"]
        for c in containers:
            assert c["securityContext"].get("allowPrivilegeEscalation") is False, \
                f"Container {c['name']} allows privilege escalation"

    def test_deployment_container_drops_all_capabilities(self):
        doc = self._get_deployment_doc()
        containers = doc["spec"]["template"]["spec"]["containers"]
        for c in containers:
            caps = c["securityContext"].get("capabilities", {})
            drop = caps.get("drop", [])
            assert "ALL" in drop, f"Container {c['name']} does not drop ALL capabilities"

    def test_deployment_has_liveness_probe(self):
        doc = self._get_deployment_doc()
        containers = doc["spec"]["template"]["spec"]["containers"]
        assert any("livenessProbe" in c for c in containers)

    def test_deployment_has_readiness_probe(self):
        doc = self._get_deployment_doc()
        containers = doc["spec"]["template"]["spec"]["containers"]
        assert any("readinessProbe" in c for c in containers)

    def test_deployment_has_resource_limits(self):
        doc = self._get_deployment_doc()
        containers = doc["spec"]["template"]["spec"]["containers"]
        for c in containers:
            limits = c.get("resources", {}).get("limits", {})
            assert limits.get("cpu") and limits.get("memory"), \
                f"Container {c['name']} missing resource limits"

    def test_deployment_has_resource_requests(self):
        doc = self._get_deployment_doc()
        containers = doc["spec"]["template"]["spec"]["containers"]
        for c in containers:
            requests = c.get("resources", {}).get("requests", {})
            assert requests.get("cpu") and requests.get("memory"), \
                f"Container {c['name']} missing resource requests"

    def test_deployment_automount_service_account_token_false(self):
        doc = self._get_deployment_doc()
        spec = doc["spec"]["template"]["spec"]
        assert spec.get("automountServiceAccountToken") is False

    def test_deployment_has_hpa_in_same_file(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "deployment.yaml")
        kinds = [d.get("kind") for d in docs if isinstance(d, dict)]
        assert "HorizontalPodAutoscaler" in kinds

    def test_deployment_has_service_in_same_file(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "deployment.yaml")
        kinds = [d.get("kind") for d in docs if isinstance(d, dict)]
        assert "Service" in kinds


# ============================================================
# SECTION 9: Kubernetes Namespace (4 tests)
# ============================================================

class TestK8sNamespace:

    def test_namespace_name_is_biometric_platform(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "namespace.yaml")
        ns = next((d for d in docs if isinstance(d, dict) and d.get("kind") == "Namespace"), None)
        assert ns is not None
        assert ns["metadata"]["name"] == "biometric-platform"

    def test_namespace_has_security_zone_label(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "namespace.yaml")
        ns = next((d for d in docs if isinstance(d, dict) and d.get("kind") == "Namespace"), None)
        labels = ns["metadata"].get("labels", {})
        assert "security-zone" in labels

    def test_namespace_has_resource_quota(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "namespace.yaml")
        kinds = [d.get("kind") for d in docs if isinstance(d, dict)]
        assert "ResourceQuota" in kinds

    def test_namespace_has_limit_range(self):
        docs = load_yaml_file(REPO_ROOT / "k8s" / "namespace.yaml")
        kinds = [d.get("kind") for d in docs if isinstance(d, dict)]
        assert "LimitRange" in kinds


# ============================================================
# SECTION 10: Kubernetes Network Policy (5 tests)
# ============================================================

class TestK8sNetworkPolicy:

    def _get_all_docs(self):
        return [d for d in load_yaml_file(REPO_ROOT / "k8s" / "network-policy.yaml")
                if isinstance(d, dict)]

    def test_network_policy_has_deny_all_policy(self):
        docs = self._get_all_docs()
        names = [d.get("metadata", {}).get("name", "") for d in docs]
        assert any("deny" in name.lower() for name in names)

    def test_network_policy_has_ingress_and_egress(self):
        docs = self._get_all_docs()
        policy_types = []
        for d in docs:
            policy_types.extend(d.get("spec", {}).get("policyTypes", []))
        assert "Ingress" in policy_types
        assert "Egress" in policy_types

    def test_network_policy_scoped_to_biometric_platform(self):
        content = (REPO_ROOT / "k8s" / "network-policy.yaml").read_text(encoding="utf-8")
        assert "biometric-platform" in content

    def test_network_policy_has_allow_internal(self):
        docs = self._get_all_docs()
        names = [d.get("metadata", {}).get("name", "") for d in docs]
        assert any("allow" in name.lower() for name in names)

    def test_network_policy_multiple_policies_defined(self):
        docs = self._get_all_docs()
        np_docs = [d for d in docs if d.get("kind") == "NetworkPolicy"]
        assert len(np_docs) >= 2


# ============================================================
# SECTION 11: Kubernetes RBAC (6 tests)
# ============================================================

class TestK8sRBAC:

    def _get_all_docs(self):
        return [d for d in load_yaml_file(REPO_ROOT / "k8s" / "rbac.yaml")
                if isinstance(d, dict)]

    def test_rbac_has_cluster_role(self):
        docs = self._get_all_docs()
        kinds = [d.get("kind") for d in docs]
        assert "ClusterRole" in kinds

    def test_rbac_has_role_binding(self):
        docs = self._get_all_docs()
        kinds = [d.get("kind") for d in docs]
        assert "RoleBinding" in kinds or "ClusterRoleBinding" in kinds

    def test_rbac_has_service_accounts(self):
        docs = self._get_all_docs()
        kinds = [d.get("kind") for d in docs]
        assert "ServiceAccount" in kinds

    def test_rbac_service_accounts_no_auto_mount(self):
        docs = self._get_all_docs()
        service_accounts = [d for d in docs if d.get("kind") == "ServiceAccount"]
        for sa in service_accounts:
            assert sa.get("automountServiceAccountToken") is False, \
                f"ServiceAccount {sa.get('metadata', {}).get('name')} should have automountServiceAccountToken: false"

    def test_rbac_no_wildcard_permissions(self):
        content = (REPO_ROOT / "k8s" / "rbac.yaml").read_text(encoding="utf-8")
        # Verify there are no wildcard resource or verb entries that aren't in quoted strings
        assert '"*"' not in content and "- '*'" not in content

    def test_rbac_scoped_to_biometric_platform(self):
        content = (REPO_ROOT / "k8s" / "rbac.yaml").read_text(encoding="utf-8")
        assert "biometric-platform" in content


# ============================================================
# SECTION 12: App Gateway Configs (9 tests)
# ============================================================

class TestAppGatewayConfigs:

    def _load_backend_config(self):
        return json.loads((REPO_ROOT / "appgateway" / "backend-config.json").read_text(encoding="utf-8"))

    def _load_frontdoor_config(self):
        return json.loads((REPO_ROOT / "appgateway" / "frontdoor-config.json").read_text(encoding="utf-8"))

    def test_backend_config_exists(self):
        assert (REPO_ROOT / "appgateway" / "backend-config.json").exists()

    def test_frontdoor_config_exists(self):
        assert (REPO_ROOT / "appgateway" / "frontdoor-config.json").exists()

    def test_waf_policy_yaml_exists(self):
        assert (REPO_ROOT / "appgateway" / "waf-policy.yaml").exists()

    def test_backend_config_is_valid_json(self):
        data = self._load_backend_config()
        assert isinstance(data, dict)

    def test_backend_config_has_required_keys(self):
        data = self._load_backend_config()
        for key in ["backend_pool", "health_probe", "routing_rules", "waf_policy"]:
            assert key in data, f"backend-config.json missing key: {key}"

    def test_backend_config_health_probe_uses_https(self):
        data = self._load_backend_config()
        probe = data.get("health_probe", {})
        assert probe.get("protocol", "").lower() == "https"

    def test_backend_config_routing_rules_not_empty(self):
        data = self._load_backend_config()
        assert len(data.get("routing_rules", [])) > 0

    def test_frontdoor_config_has_waf_enabled(self):
        data = self._load_frontdoor_config()
        assert data.get("waf_policy") == "enabled"

    def test_frontdoor_config_has_caching_disabled(self):
        data = self._load_frontdoor_config()
        assert data.get("caching") == "disabled"

    def test_frontdoor_config_routing_rules_use_https(self):
        data = self._load_frontdoor_config()
        rules = data.get("routing_rules", [])
        for rule in rules:
            accepted = rule.get("accepted_protocols", [])
            fwd = rule.get("forwarding_configuration", {})
            if accepted and "Https" in accepted:
                assert fwd.get("forwarding_protocol") == "HttpsOnly" or "redirect" in rule

    def test_waf_policy_yaml_is_valid(self):
        docs = load_yaml_file(REPO_ROOT / "appgateway" / "waf-policy.yaml")
        assert any(isinstance(d, dict) for d in docs if d is not None)

    def test_waf_policy_references_owasp(self):
        content = (REPO_ROOT / "appgateway" / "waf-policy.yaml").read_text(encoding="utf-8")
        assert "OWASP" in content

    def test_waf_policy_has_prevention_mode(self):
        content = (REPO_ROOT / "appgateway" / "waf-policy.yaml").read_text(encoding="utf-8")
        assert "Prevention" in content


# ============================================================
# SECTION 13: Intune Policies (10 tests)
# ============================================================

class TestIntunePolicies:

    def _load_compliance(self):
        return json.loads(
            (REPO_ROOT / "intune" / "device-compliance-policy.json").read_text(encoding="utf-8")
        )

    def _load_update_ring(self):
        return json.loads(
            (REPO_ROOT / "intune" / "update-ring-policy.json").read_text(encoding="utf-8")
        )

    def _load_config_profile(self):
        return json.loads(
            (REPO_ROOT / "intune" / "configuration-profile.json").read_text(encoding="utf-8")
        )

    def test_device_compliance_policy_exists(self):
        assert (REPO_ROOT / "intune" / "device-compliance-policy.json").exists()

    def test_update_ring_policy_exists(self):
        assert (REPO_ROOT / "intune" / "update-ring-policy.json").exists()

    def test_configuration_profile_exists(self):
        assert (REPO_ROOT / "intune" / "configuration-profile.json").exists()

    def test_compliance_policy_requires_bitlocker(self):
        data = self._load_compliance()
        assert data["settings"].get("bitLockerEnabled") is True

    def test_compliance_policy_requires_secure_boot(self):
        data = self._load_compliance()
        assert data["settings"].get("secureBootEnabled") is True

    def test_compliance_policy_requires_tpm(self):
        data = self._load_compliance()
        assert data["settings"].get("tpmRequired") is True

    def test_compliance_policy_requires_storage_encryption(self):
        data = self._load_compliance()
        assert data["settings"].get("storageRequireDeviceEncryption") is True

    def test_update_ring_has_quality_update_deferral(self):
        data = self._load_update_ring()
        assert data["settings"].get("qualityUpdatesDeferralPeriodInDays") is not None

    def test_update_ring_has_feature_update_deferral(self):
        data = self._load_update_ring()
        assert data["settings"].get("featureUpdatesDeferralPeriodInDays") is not None

    def test_configuration_profile_has_display_name(self):
        data = self._load_config_profile()
        assert "displayName" in data and len(data["displayName"]) > 0

    def test_configuration_profile_has_settings(self):
        data = self._load_config_profile()
        settings = data.get("settings", [])
        assert len(settings) > 0

    def test_configuration_profile_disables_browser(self):
        data = self._load_config_profile()
        settings = data.get("settings", [])
        uris = [s.get("omaUri", "") for s in settings]
        assert any("Browser" in uri for uri in uris)

    def test_compliance_policy_platform_is_windows(self):
        data = self._load_compliance()
        assert data.get("platform", "").lower().startswith("windows")


# ============================================================
# SECTION 14: Security — OPA Policy (7 tests)
# ============================================================

class TestOPAPolicy:

    def _read_opa(self):
        return (REPO_ROOT / "security" / "policies" / "opa-biometric-policy.rego").read_text(encoding="utf-8")

    def test_opa_policy_file_exists(self):
        assert (REPO_ROOT / "security" / "policies" / "opa-biometric-policy.rego").exists()

    def test_opa_policy_has_package_declaration(self):
        content = self._read_opa()
        assert "package" in content

    def test_opa_policy_denies_root_containers(self):
        content = self._read_opa()
        assert "deny" in content and "root" in content.lower()

    def test_opa_policy_denies_privileged_containers(self):
        content = self._read_opa()
        assert "privileged" in content

    def test_opa_policy_scoped_to_biometric_platform(self):
        content = self._read_opa()
        assert "biometric-platform" in content

    def test_opa_policy_checks_read_only_root_filesystem(self):
        content = self._read_opa()
        assert "readOnlyRootFilesystem" in content

    def test_opa_policy_denies_host_network(self):
        content = self._read_opa()
        assert "hostNetwork" in content

    def test_opa_policy_denies_dangerous_capabilities(self):
        content = self._read_opa()
        assert "SYS_ADMIN" in content or "dangerous_capabilities" in content


# ============================================================
# SECTION 15: Security — Linux Hardening Script (5 tests)
# ============================================================

class TestLinuxHardening:

    def _read_script(self):
        return (REPO_ROOT / "security" / "hardening" / "linux-hardening.sh").read_text(encoding="utf-8")

    def test_linux_hardening_script_exists(self):
        assert (REPO_ROOT / "security" / "hardening" / "linux-hardening.sh").exists()

    def test_hardening_script_disables_root_ssh(self):
        content = self._read_script()
        assert "PermitRootLogin" in content

    def test_hardening_script_configures_auditd(self):
        content = self._read_script()
        assert "auditd" in content

    def test_hardening_script_configures_ufw(self):
        content = self._read_script()
        assert "ufw" in content

    def test_hardening_script_hardens_kernel_params(self):
        content = self._read_script()
        assert "sysctl" in content or "kernel" in content


# ============================================================
# SECTION 16: Security Scanner Script (5 tests)
# ============================================================

class TestSecurityScannerScript:

    def _read_scanner(self):
        return (REPO_ROOT / "security" / "hardening" / "k8s-security-scan.py").read_text(encoding="utf-8")

    def test_k8s_security_scan_exists(self):
        assert (REPO_ROOT / "security" / "hardening" / "k8s-security-scan.py").exists()

    def test_scanner_has_security_scanner_class(self):
        content = self._read_scanner()
        assert "class SecurityScanner" in content

    def test_scanner_has_generate_report_method(self):
        content = self._read_scanner()
        assert "generate_security_report" in content

    def test_scanner_checks_resource_limits(self):
        content = self._read_scanner()
        assert "check_resource_limits" in content

    def test_scanner_checks_pod_security_context(self):
        content = self._read_scanner()
        assert "check_pod_security_context" in content


# ============================================================
# SECTION 17: GitHub Actions Pipeline (9 tests)
# ============================================================

class TestGitHubActionsPipeline:

    def _load_workflow(self):
        content = (REPO_ROOT / ".github" / "workflows" / "deploy.yml").read_text(encoding="utf-8")
        return yaml.safe_load(content)

    def test_deploy_yml_exists(self):
        assert (REPO_ROOT / ".github" / "workflows" / "deploy.yml").exists()

    def test_deploy_yml_is_valid_yaml(self):
        wf = self._load_workflow()
        assert isinstance(wf, dict)

    def test_deploy_yml_has_on_trigger(self):
        wf = self._load_workflow()
        triggers = get_pipeline_triggers(wf)
        assert triggers is not None

    def test_deploy_yml_triggers_on_push_to_main(self):
        wf = self._load_workflow()
        triggers = get_pipeline_triggers(wf)
        push = triggers.get("push", {}) if isinstance(triggers, dict) else {}
        branches = push.get("branches", [])
        assert "main" in branches

    def test_deploy_yml_has_jobs(self):
        wf = self._load_workflow()
        assert "jobs" in wf
        assert len(wf["jobs"]) > 0

    def test_deploy_yml_has_validate_job(self):
        wf = self._load_workflow()
        assert "validate" in wf["jobs"]

    def test_deploy_yml_has_test_job(self):
        wf = self._load_workflow()
        assert "test" in wf["jobs"]

    def test_deploy_yml_has_deploy_prod_job(self):
        wf = self._load_workflow()
        assert "deploy-prod" in wf["jobs"]

    def test_deploy_yml_runs_checkov(self):
        content = (REPO_ROOT / ".github" / "workflows" / "deploy.yml").read_text(encoding="utf-8")
        assert "checkov" in content.lower()

    def test_deploy_yml_runs_pytest(self):
        content = (REPO_ROOT / ".github" / "workflows" / "deploy.yml").read_text(encoding="utf-8")
        assert "pytest" in content

    def test_deploy_yml_uses_terraform(self):
        content = (REPO_ROOT / ".github" / "workflows" / "deploy.yml").read_text(encoding="utf-8")
        assert "terraform" in content.lower()


# ============================================================
# SECTION 18: Scripts (8 tests)
# ============================================================

class TestScripts:

    def test_infra_validator_exists(self):
        assert (REPO_ROOT / "scripts" / "infra_validator.py").exists()

    def test_security_checker_exists(self):
        assert (REPO_ROOT / "scripts" / "security_checker.py").exists()

    def test_platform_config_json_exists(self):
        assert (REPO_ROOT / "scripts" / "platform_config.json").exists()

    def test_infra_validator_has_class(self):
        content = (REPO_ROOT / "scripts" / "infra_validator.py").read_text(encoding="utf-8")
        assert "class InfraValidator" in content

    def test_infra_validator_has_run_all_validations(self):
        content = (REPO_ROOT / "scripts" / "infra_validator.py").read_text(encoding="utf-8")
        assert "run_all_validations" in content

    def test_security_checker_has_class(self):
        content = (REPO_ROOT / "scripts" / "security_checker.py").read_text(encoding="utf-8")
        assert "class SecurityChecker" in content

    def test_security_checker_has_generate_report(self):
        content = (REPO_ROOT / "scripts" / "security_checker.py").read_text(encoding="utf-8")
        assert "generate_security_report" in content

    def test_platform_config_is_valid_json(self):
        data = json.loads(
            (REPO_ROOT / "scripts" / "platform_config.json").read_text(encoding="utf-8")
        )
        assert isinstance(data, dict)


# ============================================================
# SECTION 19: Platform Config Content (6 tests)
# ============================================================

class TestPlatformConfig:

    def _load(self):
        return json.loads(
            (REPO_ROOT / "scripts" / "platform_config.json").read_text(encoding="utf-8")
        )

    def test_platform_config_has_environment(self):
        assert "environment" in self._load()

    def test_platform_config_has_aks_cluster(self):
        assert "aks_cluster" in self._load()

    def test_platform_config_has_security_zone(self):
        assert "security_zone" in self._load()

    def test_platform_config_has_key_vault_name(self):
        assert "key_vault_name" in self._load()

    def test_platform_config_has_networking_section(self):
        data = self._load()
        assert "networking" in data

    def test_platform_config_has_security_section(self):
        data = self._load()
        assert "security" in data

    def test_platform_config_security_has_waf_mode(self):
        data = self._load()
        assert "waf_mode" in data.get("security", {})

    def test_platform_config_security_private_cluster_true(self):
        data = self._load()
        assert data.get("security", {}).get("private_cluster") is True


# ============================================================
# SECTION 20: README (6 tests)
# ============================================================

class TestReadme:

    def _read(self):
        return (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    def test_readme_exists(self):
        assert (REPO_ROOT / "README.md").exists()

    def test_readme_has_overview_section(self):
        assert "Overview" in self._read()

    def test_readme_has_architecture_section(self):
        assert "Architecture" in self._read()

    def test_readme_has_security_section(self):
        assert "Security" in self._read()

    def test_readme_has_usage_section(self):
        assert "Usage" in self._read()

    def test_readme_has_github_url(self):
        assert "github.com/saikirangvariganti/opus-shropshire-aks-iot-poc" in self._read()

    def test_readme_mentions_aks(self):
        assert "AKS" in self._read() or "Kubernetes" in self._read()

    def test_readme_mentions_intune(self):
        assert "Intune" in self._read() or "intune" in self._read()


# ============================================================
# SECTION 21: Requirements (4 tests)
# ============================================================

class TestRequirements:

    def _read(self):
        return (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")

    def test_requirements_txt_exists(self):
        assert (REPO_ROOT / "requirements.txt").exists()

    def test_requirements_has_pytest(self):
        assert "pytest" in self._read()

    def test_requirements_has_pyyaml(self):
        assert "pyyaml" in self._read().lower()

    def test_requirements_has_checkov(self):
        assert "checkov" in self._read()


# ============================================================
# SECTION 22: InfraValidator Unit Tests (8 tests)
# ============================================================

class TestInfraValidatorUnit:
    """Unit-test InfraValidator logic without any live API calls."""

    def _get_validator(self):
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        from infra_validator import InfraValidator
        return InfraValidator(repo_root=str(REPO_ROOT))

    def test_infra_validator_instantiates(self):
        v = self._get_validator()
        assert v is not None

    def test_validate_aks_config_returns_dict(self):
        v = self._get_validator()
        result = v.validate_aks_config()
        assert isinstance(result, dict)

    def test_validate_aks_config_has_passed_key(self):
        v = self._get_validator()
        result = v.validate_aks_config()
        assert "passed" in result

    def test_validate_aks_config_has_findings_list(self):
        """validate_aks_config must return a list of findings (may include module-level checks)."""
        v = self._get_validator()
        result = v.validate_aks_config()
        assert isinstance(result.get("findings"), list)

    def test_validate_appgateway_config_returns_dict(self):
        v = self._get_validator()
        result = v.validate_appgateway_config()
        assert isinstance(result, dict)

    def test_validate_intune_policies_returns_dict(self):
        v = self._get_validator()
        result = v.validate_intune_policies()
        assert isinstance(result, dict)

    def test_validate_security_controls_returns_dict(self):
        v = self._get_validator()
        result = v.validate_security_controls()
        assert isinstance(result, dict)

    def test_run_all_validations_returns_overall_status(self):
        v = self._get_validator()
        report = v.run_all_validations()
        assert "overall_status" in report
        assert report["overall_status"] in ("PASSED", "FAILED")


# ============================================================
# SECTION 23: SecurityChecker Unit Tests (8 tests)
# ============================================================

class TestSecurityCheckerUnit:
    """Unit-test SecurityChecker logic without any live API calls."""

    def _get_checker(self):
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        from security_checker import SecurityChecker
        return SecurityChecker(repo_root=str(REPO_ROOT))

    def test_security_checker_instantiates(self):
        c = self._get_checker()
        assert c is not None

    def test_check_network_policies_returns_dict(self):
        c = self._get_checker()
        result = c.check_network_policies()
        assert isinstance(result, dict)

    def test_check_network_policies_has_findings(self):
        c = self._get_checker()
        result = c.check_network_policies()
        assert "findings" in result

    def test_check_rbac_config_returns_dict(self):
        c = self._get_checker()
        result = c.check_rbac_config()
        assert isinstance(result, dict)

    def test_check_pod_security_returns_dict(self):
        c = self._get_checker()
        result = c.check_pod_security()
        assert isinstance(result, dict)

    def test_check_key_vault_config_returns_dict(self):
        c = self._get_checker()
        result = c.check_key_vault_config()
        assert isinstance(result, dict)

    def test_generate_security_report_returns_dict(self):
        c = self._get_checker()
        report = c.generate_security_report()
        assert isinstance(report, dict)

    def test_generate_security_report_has_report_title(self):
        c = self._get_checker()
        report = c.generate_security_report()
        assert "report_title" in report


# ============================================================
# SECTION 24: K8s Security Scanner Unit Tests (5 tests)
# ============================================================

class TestK8sSecurityScannerUnit:
    """Unit-test SecurityScanner class from k8s-security-scan.py."""

    def _get_scanner(self):
        sys.path.insert(0, str(REPO_ROOT / "security" / "hardening"))
        # Module name has hyphens, use importlib
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "k8s_security_scan",
            str(REPO_ROOT / "security" / "hardening" / "k8s-security-scan.py")
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.SecurityScanner(manifests_dir=str(REPO_ROOT / "k8s"))

    def test_scanner_instantiates(self):
        s = self._get_scanner()
        assert s is not None

    def test_scanner_scans_deployment_yaml(self):
        s = self._get_scanner()
        result = s.scan_deployment_security(str(REPO_ROOT / "k8s" / "deployment.yaml"))
        assert "findings" in result

    def test_scanner_generates_report(self):
        s = self._get_scanner()
        report = s.generate_security_report()
        assert isinstance(report, dict)
        assert "manifests_scanned" in report

    def test_scanner_report_has_severity_summary(self):
        s = self._get_scanner()
        report = s.generate_security_report()
        assert "severity_summary" in report

    def test_scanner_report_scans_multiple_manifests(self):
        s = self._get_scanner()
        report = s.generate_security_report()
        assert len(report.get("manifests_scanned", [])) >= 1
