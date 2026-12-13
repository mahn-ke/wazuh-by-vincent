# Only "._+" as special characters: Wazuh's start scripts write the passwords
# unquoted into YAML and through sed, and the API requires one non-alphanumeric
locals {
  wazuh_passwords = {
    indexer   = "WAZUH_INDEXER_PASSWORD"
    dashboard = "WAZUH_DASHBOARD_PASSWORD"
    api       = "WAZUH_API_PASSWORD"
  }
}

resource "random_password" "wazuh" {
  for_each = local.wazuh_passwords

  length           = 32
  override_special = "._+"
  min_upper        = 1
  min_lower        = 1
  min_numeric      = 1
  min_special      = 1
}

resource "github_actions_secret" "wazuh" {
  for_each = local.wazuh_passwords

  repository      = "wazuh-by-vincent"
  secret_name     = each.value
  plaintext_value = random_password.wazuh[each.key].result
}

# Dashboard login (user "admin"): terraform -chdir=infrastructure output -raw dashboard_admin_password
output "dashboard_admin_password" {
  value     = random_password.wazuh["indexer"].result
  sensitive = true
}
