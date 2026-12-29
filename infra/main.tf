# Names follow the Cloud Adoption Framework: <type>-<workload>-<environment>-<region>
locals {
  suffix        = "${var.workload}-${var.environment}-${var.location}"
  function_name = "func-${local.suffix}-${random_string.function.result}"
  tags = {
    workload    = var.workload
    environment = var.environment
    managed_by  = "terraform"
  }
}

resource "azurerm_resource_group" "main" {
  name     = "rg-${local.suffix}"
  location = var.location
  tags     = local.tags
}

# --- Storage: sessions and messages (table), attachments and app package (blob) ---

# Storage account names are global and allow only lowercase letters and digits.
resource "random_string" "storage" {
  length  = 6
  upper   = false
  special = false
}

resource "azurerm_storage_account" "main" {
  name                            = "st${var.workload}${var.environment}${random_string.storage.result}"
  resource_group_name             = azurerm_resource_group.main.name
  location                        = azurerm_resource_group.main.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  shared_access_key_enabled       = false
  default_to_oauth_authentication = true
  allow_nested_items_to_be_public = false
  local_user_enabled              = false
  tags                            = local.tags
}

resource "azurerm_storage_container" "main" {
  for_each           = toset(["app-package", "attachments"])
  name               = each.key
  storage_account_id = azurerm_storage_account.main.id
}

# Backstop for the relay's own daily purge, which deletes after 30 days.
resource "azurerm_storage_management_policy" "main" {
  storage_account_id = azurerm_storage_account.main.id
  rule {
    name    = "delete-old-attachments"
    enabled = true
    filters {
      blob_types   = ["blockBlob"]
      prefix_match = ["attachments/"]
    }
    actions {
      base_blob {
        delete_after_days_since_creation_greater_than = 31
      }
    }
  }
}

# --- Monitoring ---

resource "azurerm_log_analytics_workspace" "main" {
  name                = "log-${local.suffix}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = 0.1
  tags                = local.tags
}

resource "azurerm_application_insights" "main" {
  name                         = "appi-${local.suffix}"
  resource_group_name          = azurerm_resource_group.main.name
  location                     = azurerm_resource_group.main.location
  workspace_id                 = azurerm_log_analytics_workspace.main.id
  application_type             = "web"
  local_authentication_enabled = false
  tags                         = local.tags
}

# --- Identity: the app's only way to reach storage and monitoring ---

resource "azurerm_user_assigned_identity" "main" {
  name                = "id-${local.suffix}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  tags                = local.tags
}

resource "azurerm_role_assignment" "main" {
  for_each = {
    # Blob Data Owner is what the Functions host requires for its own storage.
    "Storage Blob Data Owner"        = azurerm_storage_account.main.id
    "Storage Table Data Contributor" = azurerm_storage_account.main.id
    "Monitoring Metrics Publisher"   = azurerm_application_insights.main.id
  }
  role_definition_name = each.key
  scope                = each.value
  principal_id         = azurerm_user_assigned_identity.main.principal_id
  principal_type       = "ServicePrincipal"
}

# --- Relay ---

# Function app names are global (they form the *.azurewebsites.net hostname).
resource "random_string" "function" {
  length  = 6
  upper   = false
  special = false
}

resource "azurerm_service_plan" "main" {
  name                = "asp-${local.suffix}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  os_type             = "Linux"
  sku_name            = "FC1"
  tags                = local.tags
}

resource "azurerm_function_app_flex_consumption" "main" {
  name                = local.function_name
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  service_plan_id     = azurerm_service_plan.main.id

  # The relay is a Rust program that the Functions host starts and passes requests on to.
  runtime_name           = "custom"
  runtime_version        = "1.0" # The only version of the custom runtime. It says nothing about Rust.
  instance_memory_in_mb  = var.instance_memory_in_mb
  maximum_instance_count = var.maximum_instance_count
  # Requests mostly sit waiting for messages, so one instance can hold many.
  http_concurrency = 100

  storage_container_type            = "blobContainer"
  storage_container_endpoint        = "${azurerm_storage_account.main.primary_blob_endpoint}${azurerm_storage_container.main["app-package"].name}"
  storage_authentication_type       = "UserAssignedIdentity"
  storage_user_assigned_identity_id = azurerm_user_assigned_identity.main.id

  https_only                                     = true
  webdeploy_publish_basic_authentication_enabled = false

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.main.id]
  }

  site_config {
    minimum_tls_version                    = "1.2"
    scm_minimum_tls_version                = "1.2"
    http2_enabled                          = true
    application_insights_connection_string = azurerm_application_insights.main.connection_string
  }

  app_settings = {
    ADMIN_KEY_SHA256     = var.admin_key_sha256
    STORAGE_ACCOUNT_NAME = azurerm_storage_account.main.name
    AZURE_CLIENT_ID      = azurerm_user_assigned_identity.main.client_id

    # Set empty on purpose. Otherwise the provider adds a connection string holding the account key, which
    # cannot work with shared keys disabled and stops the host using the identity settings below.
    AzureWebJobsStorage              = ""
    AzureWebJobsStorage__accountName = azurerm_storage_account.main.name
    AzureWebJobsStorage__credential  = "managedidentity"
    AzureWebJobsStorage__clientId    = azurerm_user_assigned_identity.main.client_id

    APPLICATIONINSIGHTS_AUTHENTICATION_STRING = "ClientId=${azurerm_user_assigned_identity.main.client_id};Authorization=AAD"
    FUNCTIONS_REQUEST_BODY_SIZE_LIMIT         = "6291456" # 6 MiB, just above the attachment limit

    # Has the host pass on the client address that Azure's front end reports. Otherwise the relay sees every
    # request as coming from the front end, and its limit on join attempts applies to all clients together.
    ASPNETCORE_FORWARDEDHEADERS_ENABLED = "true"
  }

  tags       = local.tags
  depends_on = [azurerm_role_assignment.main]
}
