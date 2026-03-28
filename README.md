# opus-shropshire-aks-iot-poc

**GitHub:** https://github.com/saikirangvariganti/opus-shropshire-aks-iot-poc

## Overview

This proof-of-concept demonstrates a greenfield Azure Kubernetes Service (AKS) deployment tailored for Opus Shropshire's government and biometric workloads. It covers a security-hardened, private AKS cluster with Azure Application Gateway (WAF), Azure Front Door, Windows IoT Enterprise device management via Microsoft Intune, and full Terraform Infrastructure-as-Code. The solution targets the stringent compliance and security requirements common in public sector and biometric data environments.

## Architecture

```
Internet
   |
Azure Front Door (WAF + CDN)
   |
Azure Application Gateway (WAF v2 - OWASP ruleset)
   |
Private AKS Cluster (Azure CNI, RBAC, Managed Identity)
   |
biometric-platform namespace (restricted security zone)
   |
Biometric API Pods (non-root, read-only FS, resource limits)
   |
Azure Key Vault (private endpoint, purge protection)
```

- All traffic enters via **Azure Front Door** for global load balancing and edge WAF.
- **Azure Application Gateway** provides layer-7 routing and OWASP-based WAF inside the virtual network.
- The **AKS cluster** is private (no public API server endpoint), uses Azure CNI networking, and enforces RBAC with managed identities.
- Secrets are stored in **Azure Key Vault** with private endpoint — no public access.
- **Windows IoT Enterprise** devices (biometric kiosks) are managed via **Microsoft Intune** with BitLocker, TPM, and Secure Boot compliance policies.

## Components

| Component | Technology | Purpose |
|-----------|-----------|---------|
| AKS Cluster | azurerm_kubernetes_cluster | Private Kubernetes for biometric workloads |
| Networking | VNet, Subnets, NSGs | Network isolation for AKS and App Gateway |
| Application Gateway | azurerm_application_gateway | L7 ingress with WAF v2 |
| Front Door | azurerm_frontdoor | Global traffic manager with WAF |
| Key Vault | azurerm_key_vault | Secrets, certs, cryptographic keys |
| Managed Identity | azurerm_user_assigned_identity | Passwordless Azure RBAC for AKS |
| Intune Policies | JSON policies | Windows IoT Enterprise device compliance |
| OPA Policies | Rego | Policy-as-code for container security |
| GitHub Actions | YAML pipeline | CI/CD with security scanning |

## Security

### Cluster Security
- Private AKS cluster (API server not publicly accessible)
- Azure CNI with network policies (deny-all by default)
- RBAC with least-privilege ClusterRoles
- Pod security context: `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`
- OPA Gatekeeper policies deny privileged containers and containers running as root

### Network Security
- All inter-pod traffic denied by default; only explicit allow rules permitted
- Azure Application Gateway WAF v2 with OWASP 3.2 ruleset
- Azure Front Door WAF for edge protection
- NSGs restricting subnet-level traffic

### Data Security
- Azure Key Vault with purge protection and soft-delete enabled
- Private endpoint for Key Vault (no public network access)
- TLS 1.2+ enforced on all ingress routes
- Biometric data endpoints protected by custom WAF rules

### Device Security (Intune)
- BitLocker encryption required
- Secure Boot and TPM required
- Minimum OS version enforced
- Deferred update rings to control patch deployment
- Kiosk mode with browser disabled via OMA-URI

### Linux Node Hardening
- Root SSH disabled
- Password complexity policy enforced
- `auditd` enabled for system call auditing
- UFW firewall configured
- Kernel parameters hardened (ASLR, IP forwarding controls)

## Prerequisites

- Azure subscription with Contributor access
- Terraform >= 1.5.0
- Azure CLI >= 2.50.0
- kubectl >= 1.28
- Python 3.9+ with pip
- GitHub Actions secrets: `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID`

## Usage

### 1. Clone the repository
```bash
git clone https://github.com/saikirangvariganti/opus-shropshire-aks-iot-poc.git
cd opus-shropshire-aks-iot-poc
```

### 2. Install Python dependencies
```bash
pip install -r requirements.txt
```

### 3. Initialize and deploy Terraform
```bash
cd terraform
terraform init
terraform plan -var="environment=dev" -out=tfplan
terraform apply tfplan
```

### 4. Apply Kubernetes manifests
```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/rbac.yaml
kubectl apply -f k8s/network-policy.yaml
kubectl apply -f k8s/pod-security-policy.yaml
kubectl apply -f k8s/deployment.yaml
```

### 5. Validate infrastructure
```bash
python scripts/infra_validator.py
python scripts/security_checker.py
```

### 6. Apply Intune policies
Import JSON files from `intune/` via Microsoft Endpoint Manager (Intune) portal or Graph API.

## Testing

Run the full test suite:
```bash
python -m pytest tests/test_opus_shropshire_poc.py -v
```

Run security scan:
```bash
python security/hardening/k8s-security-scan.py
checkov -d terraform/
```

### CI/CD Pipeline
The GitHub Actions workflow (`.github/workflows/deploy.yml`) runs automatically on push:
1. **validate** — Terraform fmt/validate + Checkov security scan
2. **test** — pytest suite
3. **plan** — Terraform plan
4. **deploy-dev** — Deploy to dev environment
5. **deploy-prod** — Deploy to production (requires manual approval)
