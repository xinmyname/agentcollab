terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "azurerm" {
  subscription_id = var.subscription_id
  # The storage account has shared keys disabled, so use Microsoft Entra ID.
  storage_use_azuread = true
  features {
    resource_group {
      # Azure adds an alert group for Application Insights that Terraform does not track, which would
      # otherwise make every destroy fail. The group is only for this app, so do not add anything to it.
      prevent_deletion_if_contains_resources = false
    }
  }
}
