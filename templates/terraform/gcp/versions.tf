terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.30"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }

  # Invariant #4: remote state with native GCS object-generation locking, never
  # local. Partial config — bucket and prefix are lab-specific and supplied via
  # backend.hcl (`terraform init -backend-config=backend.hcl`).
  backend "gcs" {}
}
