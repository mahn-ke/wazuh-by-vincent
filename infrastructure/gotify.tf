provider "gotify" {
  endpoint = "https://notifications.by.vincent.mahn.ke"
}

# Gotify app the manager's custom-gotify integration sends alerts of level 10 and above to
resource "gotify_application" "wazuh" {
  name        = "wazuh"
  description = "wazuh.by.vincent.mahn.ke: security alerts of level 10 and above"
}

# The deploy workflow turns repo secrets into env vars for docker compose (GOTIFY_TOKEN → manager).
# On the very first apply the secret appears after this run started, so re-run the deploy once.
resource "github_actions_secret" "gotify_token" {
  repository      = "wazuh-by-vincent"
  secret_name     = "GOTIFY_TOKEN"
  plaintext_value = gotify_application.wazuh.token

  # Gotify only returns the token when it creates the app; the provider's refresh reads it
  # back as empty and would then blank the secret on every later apply
  lifecycle {
    ignore_changes = [plaintext_value]
  }
}
