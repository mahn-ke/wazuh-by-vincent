group "default" {
  targets = ["indexer", "dashboard", "manager", "docker-agent"]
}

target "_common" {
  platforms = ["linux/amd64"]
  labels = {
    "org.opencontainers.image.source" = "https://github.com/mahn-ke/wazuh-by-vincent"
  }
}

target "indexer" {
  inherits = ["_common"]
  context  = "images/indexer"
  tags     = ["ghcr.io/mahn-ke/wazuh-by-vincent/indexer:latest"]
}

target "dashboard" {
  inherits = ["_common"]
  context  = "images/dashboard"
  tags     = ["ghcr.io/mahn-ke/wazuh-by-vincent/dashboard:latest"]
}

target "manager" {
  inherits = ["_common"]
  context  = "images/manager"
  tags     = ["ghcr.io/mahn-ke/wazuh-by-vincent/manager:latest"]
}

target "docker-agent" {
  inherits = ["_common"]
  context  = "images/docker-agent"
  tags     = ["ghcr.io/mahn-ke/wazuh-by-vincent/docker-agent:latest"]
}
