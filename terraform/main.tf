
terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

resource "google_storage_bucket" "cloudsentinel_test" {
  name          = var.test_bucket_name
  location      = "ASIA-SOUTH1"
  storage_class = "STANDARD"

  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  logging {
    log_bucket        = var.access_log_bucket_name
    log_object_prefix = "cloudsentinel-access-logs/"
  }

  versioning {
    enabled = true
  }

  labels = {
    project     = "cloudsentinel-ai"
    environment = "security-testing"
    managed_by  = "terraform"
  }
}
