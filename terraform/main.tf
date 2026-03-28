terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.80"
    }
  }
  backend "azurerm" {
    resource_group_name  = "tfstate-rg"
    storage_account_name = "tfstatebiometric"
    container_name       = "tfstate"
    key                  = "opus-shropshire-aks.tfstate"
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = true
    }
  }
}

resource "azurerm_resource_group" "main" {
  name     = "rg-${var.cluster_name}-${var.environment}"
  location = var.location

  tags = {
    environment  = var.environment
    project      = "opus-shropshire"
    managed_by   = "terraform"
    security_zone = "restricted"
  }
}

module "networking" {
  source              = "./modules/networking"
  resource_group_name = azurerm_resource_group.main.name
  location            = var.location
  environment         = var.environment
  cluster_name        = var.cluster_name
  vnet_address_space  = var.vnet_address_space
  aks_subnet_prefix   = var.aks_subnet_prefix
  appgw_subnet_prefix = var.appgw_subnet_prefix
}

module "security" {
  source              = "./modules/security"
  resource_group_name = azurerm_resource_group.main.name
  location            = var.location
  environment         = var.environment
  key_vault_name      = var.key_vault_name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  subnet_id           = module.networking.aks_subnet_id
}

module "aks" {
  source              = "./modules/aks"
  resource_group_name = azurerm_resource_group.main.name
  location            = var.location
  environment         = var.environment
  cluster_name        = var.cluster_name
  node_count          = var.node_count
  aks_subnet_id       = module.networking.aks_subnet_id
  identity_id         = module.security.managed_identity_id
  key_vault_id        = module.security.key_vault_id
}

# Azure Application Gateway with WAF v2
resource "azurerm_application_gateway" "main" {
  name                = "appgw-${var.cluster_name}-${var.environment}"
  resource_group_name = azurerm_resource_group.main.name
  location            = var.location

  sku {
    name     = var.app_gateway_sku
    tier     = "WAF_v2"
    capacity = 2
  }

  waf_configuration {
    enabled          = true
    firewall_mode    = "Prevention"
    rule_set_type    = "OWASP"
    rule_set_version = "3.2"

    disabled_rule_group {
      rule_group_name = "REQUEST-920-PROTOCOL-ENFORCEMENT"
      rules           = [920300, 920440]
    }
  }

  gateway_ip_configuration {
    name      = "appgw-ip-config"
    subnet_id = module.networking.appgw_subnet_id
  }

  frontend_port {
    name = "https-port"
    port = 443
  }

  frontend_ip_configuration {
    name                 = "appgw-frontend-ip"
    public_ip_address_id = azurerm_public_ip.appgw.id
  }

  backend_address_pool {
    name = "biometric-api"
  }

  backend_http_settings {
    name                  = "biometric-https-settings"
    cookie_based_affinity = "Disabled"
    protocol              = "Https"
    port                  = 443
    request_timeout       = 30

    probe_name = "biometric-health-probe"
  }

  probe {
    name                = "biometric-health-probe"
    protocol            = "Https"
    path                = "/health"
    interval            = 30
    timeout             = 30
    unhealthy_threshold = 3
    host                = "biometric-api.internal"
  }

  http_listener {
    name                           = "biometric-https-listener"
    frontend_ip_configuration_name = "appgw-frontend-ip"
    frontend_port_name             = "https-port"
    protocol                       = "Https"
    ssl_certificate_name           = "biometric-tls"
  }

  request_routing_rule {
    name                       = "api-routing-rule"
    rule_type                  = "Basic"
    http_listener_name         = "biometric-https-listener"
    backend_address_pool_name  = "biometric-api"
    backend_http_settings_name = "biometric-https-settings"
    priority                   = 100
  }

  ssl_certificate {
    name                = "biometric-tls"
    key_vault_secret_id = module.security.tls_cert_secret_id
  }

  tags = {
    environment = var.environment
    project     = "opus-shropshire"
  }
}

resource "azurerm_public_ip" "appgw" {
  name                = "pip-appgw-${var.cluster_name}-${var.environment}"
  resource_group_name = azurerm_resource_group.main.name
  location            = var.location
  allocation_method   = "Static"
  sku                 = "Standard"
}

# Azure Front Door
resource "azurerm_frontdoor" "main" {
  name                = var.front_door_name
  resource_group_name = azurerm_resource_group.main.name

  routing_rule {
    name               = "api-routing"
    accepted_protocols = ["Https"]
    patterns_to_match  = ["/api/*", "/health"]
    frontend_endpoints = ["biometric-frontend"]

    forwarding_configuration {
      forwarding_protocol = "HttpsOnly"
      backend_pool_name   = "biometric-aks"
      cache_enabled       = false
    }
  }

  backend_pool_load_balancing {
    name = "biometric-load-balancing"
  }

  backend_pool_health_probe {
    name     = "biometric-health-probe"
    protocol = "Https"
    path     = "/health"
  }

  backend_pool {
    name = "biometric-aks"

    backend {
      host_header = azurerm_public_ip.appgw.ip_address
      address     = azurerm_public_ip.appgw.ip_address
      http_port   = 80
      https_port  = 443
    }

    load_balancing_name = "biometric-load-balancing"
    health_probe_name   = "biometric-health-probe"
  }

  frontend_endpoint {
    name      = "biometric-frontend"
    host_name = "${var.front_door_name}.azurefd.net"
  }

  tags = {
    environment = var.environment
    project     = "opus-shropshire"
  }
}

data "azurerm_client_config" "current" {}
