output "cluster_id" {
  description = "Resource ID of the AKS cluster"
  value       = module.aks.cluster_id
  sensitive   = false
}

output "cluster_endpoint" {
  description = "API server endpoint of the AKS cluster"
  value       = module.aks.cluster_endpoint
  sensitive   = true
}

output "app_gateway_id" {
  description = "Resource ID of the Azure Application Gateway"
  value       = azurerm_application_gateway.main.id
}

output "front_door_endpoint" {
  description = "Frontend endpoint URL of the Azure Front Door"
  value       = "https://${var.front_door_name}.azurefd.net"
}

output "key_vault_uri" {
  description = "URI of the Azure Key Vault"
  value       = module.security.key_vault_uri
}

output "resource_group_name" {
  description = "Name of the resource group"
  value       = azurerm_resource_group.main.name
}

output "appgw_public_ip" {
  description = "Public IP address of the Application Gateway"
  value       = azurerm_public_ip.appgw.ip_address
}

output "managed_identity_client_id" {
  description = "Client ID of the managed identity used by AKS"
  value       = module.security.managed_identity_client_id
}
