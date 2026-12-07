variable "aws_region" {
  description = "Primary AWS region (e.g., me-south-1 for Bahrain or us-east-1)"
  type        = string
  default     = "me-south-1"
}

variable "project_name" {
  description = "Project prefix for security resources"
  type        = string
  default     = "cloud-secops-hub"
}
