variable "project_id" {
  description = "Google Cloud project ID used for security testing."
  type        = string
}

variable "region" {
  description = "Google Cloud region used for security testing."
  type        = string
  default     = "asia-south1"
}

variable "test_bucket_name" {
  description = "Globally unique name for the security-testing bucket."
  type        = string
}

variable "access_log_bucket_name" {
  description = "Existing bucket name used to store access logs."
  type        = string
}
