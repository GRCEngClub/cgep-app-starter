module "workload_kms" {
  source = "./modules/kms"

  name        = "${local.name_prefix}-workload-key"
  description = "Encryption key for S3 uploads and DynamoDB."
}

module "evidence_kms" {
  source = "./modules/kms"

  name        = "${local.name_prefix}-evidence-key"
  description = "Encryption key for the compliance evidence vault."
}