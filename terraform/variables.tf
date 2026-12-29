variable "aws_region" {
  type        = string
  description = "AWS region for the starter."
  default     = "us-east-1"
}

variable "github_repository" {
  type        = string
  description = "GitHub owner/repository allowed to assume the capstone deployment role. Update this after forking."
  default     = "GRCEngClub/cgep-app-starter"
}

variable "github_environment" {
  type        = string
  description = "Protected GitHub Actions environment allowed to assume the capstone deployment role."
  default     = "capstone-deploy"
}
