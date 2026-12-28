terraform {
  backend "s3" {
    bucket       = "cgep-tfstate-834289204223-us-east-1"
    key          = "cgep/intake/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}