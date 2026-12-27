variable "aws_region" {
  description = "Primary AWS region (me-south-1 Bahrain for PDPL residency)"
  type        = string
  default     = "me-south-1"
  validation {
    condition     = contains(["me-south-1", "me-central-1", "us-east-1"], var.aws_region)
    error_message = "Region must be an approved deployment region."
  }
}
variable "project_name" {
  description = "Project prefix for security resources"
  type        = string
  default     = "cloud-secops-hub"
  validation {
    condition     = can(regex("^[a-z0-9-]+$", var.project_name)) && length(var.project_name) <= 30
    error_message = "Project name must be lowercase letters, numbers, hyphens (max 30)."
  }
}
variable "object_lock_mode" {
  description = "S3 Object Lock mode for telemetry bucket. COMPLIANCE is irreversible for retention period; GOVERNANCE allows privileged bypass. Choose with GRC/legal before first apply - Object Lock can only be enabled at bucket creation."
  type        = string
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.object_lock_mode)
    error_message = "object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}
