terraform {
  required_version = ">= 1.6, < 2.0"
}

# terraform_data is built into Terraform. No external provider or remote backend.
variable "configuration" {
  type = object({
    scope = string
    resources = map(object({
      owner         = string
      annual_usd    = number
      permissions   = list(string)
      public_access = bool
    }))
  })
  validation {
    condition = (
      var.configuration.scope == "local" &&
      alltrue([for k in ["edr", "asset", "sase"] : contains(keys(var.configuration.resources), k)]) &&
      alltrue([for k, v in var.configuration.resources :
        contains(["edr", "asset", "sase", "legacy", "sase-pilot"], k) &&
        v.owner == lookup({ edr = "endpoint-security", asset = "asset-security", sase = "network-security", legacy = "network-security", "sase-pilot" = "network-security" }, k, "") &&
        v.permissions == tolist(["read_inventory"]) &&
        !v.public_access &&
        v.annual_usd >= 0 && floor(v.annual_usd) == v.annual_usd
      ]) &&
      sum([for v in var.configuration.resources : v.annual_usd]) <= 330000
    )
    error_message = "Local fixture scope, scoped read permission, approved owners, mandatory tools and budget required."
  }
}

resource "terraform_data" "tool" {
  for_each = var.configuration.resources
  input    = each.value
}

output "configuration" {
  value = {
    scope     = var.configuration.scope
    resources = { for k, v in terraform_data.tool : k => v.output }
  }
}
