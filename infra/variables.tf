terraform {
  required_version = ">= 1.8.0"
  backend "gcs" {
    bucket = "seqmo-system-monitor-tfstate"
    prefix = "seqmo-monitor/prod"
  }
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 7.0"
    }
  }
}

variable "project_id" {
  type        = string
  description = "Dedicated, billing-enabled seQmo Google Cloud project."
  validation {
    condition     = var.project_id == "seqmo-system"
    error_message = "This deployment is scoped to seqmo-system."
  }
}

variable "region" {
  type    = string
  default = "asia-northeast1"
}

variable "dashboard_origin" {
  type        = string
  description = "Public dashboard HTTPS origin used by worker notifications. Defaults to the Cloud Run dashboard when unset."
  default     = null
  validation {
    condition     = var.dashboard_origin == null ? true : can(regex("^https://[a-zA-Z0-9.-]+(:[0-9]+)?$", var.dashboard_origin))
    error_message = "Use an HTTPS origin without a path or trailing slash."
  }
}

variable "image" {
  type        = string
  description = "Immutable Artifact Registry image reference built from the repository Dockerfile."
  validation {
    condition     = can(regex("-docker\\.pkg\\.dev/.+@sha256:[a-f0-9]{64}$", var.image))
    error_message = "Use an Artifact Registry image pinned to its sha256 digest."
  }
}

variable "worker_image" {
  type        = string
  description = "Optional immutable worker image for independently verified monitoring releases."
  default     = null
  validation {
    condition     = var.worker_image == null ? true : can(regex("-docker\\.pkg\\.dev/.+@sha256:[a-f0-9]{64}$", var.worker_image))
    error_message = "Use an Artifact Registry worker image pinned to its sha256 digest."
  }
}

variable "bq_max_bytes" {
  type    = number
  default = 10737418240
  validation {
    condition     = var.bq_max_bytes >= 10485760
    error_message = "BigQuery must allow at least 10 MiB per query."
  }
}

variable "email" {
  type = object({
    from        = string
    secret_name = string
  })
  description = "Optional sender and existing Secret Manager secret ID containing a Resend API key."
  default     = null
}

provider "google" {
  project               = var.project_id
  region                = var.region
  billing_project       = var.project_id
  user_project_override = true
}

provider "google-beta" {
  project               = var.project_id
  region                = var.region
  billing_project       = var.project_id
  user_project_override = true
}

variable "configure_firebase" {
  type        = bool
  description = "Enable Firebase and set up Authentication only for a new project. Disable to reuse existing Firebase Authentication."
  default     = true
}

variable "firebase_web_api_key" {
  type        = string
  default     = null
  sensitive   = true
  description = "Existing Firebase Web API key for the deployment project."
}

variable "monitoring_notification_channels" {
  description = "Existing Cloud Monitoring channel IDs for independent platform outage notifications."
  type        = list(string)
  default     = []
}

variable "monitoring_critical_email" {
  description = "Independent delivery destination for critical monitoring-platform outages."
  type        = string
  default     = null
  validation {
    condition     = var.monitoring_critical_email == null ? true : can(regex("^[^@ ]+@[^@ ]+\\.[^@ ]+$", var.monitoring_critical_email))
    error_message = "Provide one valid notification email address."
  }
}

variable "official_monitoring_enabled" {
  description = "Enable globally leased public advisory and status collectors after reviewing source terms and monitoring destinations."
  type        = bool
  default     = false
}
