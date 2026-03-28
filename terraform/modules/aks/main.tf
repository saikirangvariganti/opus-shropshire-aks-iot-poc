resource "azurerm_kubernetes_cluster" "main" {
  name                = var.cluster_name
  location            = var.location
  resource_group_name = var.resource_group_name
  dns_prefix          = "${var.cluster_name}-${var.environment}"
  kubernetes_version  = var.kubernetes_version

  # Private cluster - API server not publicly accessible
  private_cluster_enabled             = true
  private_cluster_public_fqdn_enabled = false

  default_node_pool {
    name                = "system"
    node_count          = var.node_count
    vm_size             = var.vm_size
    vnet_subnet_id      = var.aks_subnet_id
    os_disk_size_gb     = 128
    os_disk_type        = "Managed"
    type                = "VirtualMachineScaleSets"
    enable_auto_scaling = true
    min_count           = var.node_count
    max_count           = var.node_count * 3

    node_labels = {
      "security-zone" = "restricted"
      "workload-type" = "biometric"
    }

    node_taints = []
  }

  # Managed Identity for AKS
  identity {
    type         = "UserAssigned"
    identity_ids = [var.identity_id]
  }

  # Azure CNI networking
  network_profile {
    network_plugin     = "azure"
    network_policy     = "azure"
    load_balancer_sku  = "standard"
    outbound_type      = "loadBalancer"
    service_cidr       = "10.100.0.0/16"
    dns_service_ip     = "10.100.0.10"
  }

  # RBAC with Azure AD integration
  azure_active_directory_role_based_access_control {
    managed                = true
    azure_rbac_enabled     = true
  }

  # Key Vault secrets provider
  key_vault_secrets_provider {
    secret_rotation_enabled  = true
    secret_rotation_interval = "2m"
  }

  # Enable monitoring
  oms_agent {
    log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  }

  # Security hardening
  http_application_routing_enabled = false
  open_service_mesh_enabled        = false

  linux_profile {
    admin_username = "aksadmin"

    ssh_key {
      key_data = var.ssh_public_key
    }
  }

  tags = {
    environment   = var.environment
    project       = "opus-shropshire"
    security_zone = "restricted"
  }
}

resource "azurerm_log_analytics_workspace" "main" {
  name                = "law-${var.cluster_name}-${var.environment}"
  location            = var.location
  resource_group_name = var.resource_group_name
  sku                 = "PerGB2018"
  retention_in_days   = 90
}

# Additional node pool for biometric workloads
resource "azurerm_kubernetes_cluster_node_pool" "biometric" {
  name                  = "biometric"
  kubernetes_cluster_id = azurerm_kubernetes_cluster.main.id
  vm_size               = "Standard_D8s_v3"
  node_count            = 2
  vnet_subnet_id        = var.aks_subnet_id
  enable_auto_scaling   = true
  min_count             = 2
  max_count             = 10

  node_labels = {
    "workload-type"  = "biometric"
    "security-level" = "high"
  }

  node_taints = ["dedicated=biometric:NoSchedule"]

  tags = {
    environment = var.environment
    project     = "opus-shropshire"
  }
}
