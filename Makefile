.PHONY: deploy plan test audit-test policy-test destroy fmt creds

# Set AWS_PROFILE in your shell before running, or pass on the command line:
#   make deploy AWS_PROFILE=my-sandbox
AWS_PROFILE ?= default
TERRAFORM_VERSION := $(strip $(shell cat .terraform-version 2>/dev/null))

# Resolve Terraform explicitly so make recipes work even if /bin/sh has a
# different PATH than the interactive zsh shell.
TERRAFORM := $(or \
	$(shell command -v terraform 2>/dev/null), \
	$(shell test -x "$(HOME)/.local/terraform-$(TERRAFORM_VERSION)/terraform" && echo "$(HOME)/.local/terraform-$(TERRAFORM_VERSION)/terraform"), \
	$(shell test -x /opt/homebrew/bin/terraform && echo /opt/homebrew/bin/terraform), \
	$(shell test -x /usr/local/bin/terraform && echo /usr/local/bin/terraform))

ifeq ($(strip $(TERRAFORM)),)
$(error Terraform not found. Install it or set TERRAFORM=/path/to/terraform)
endif

TERRAFORM_ACTUAL_VERSION := $(shell $(TERRAFORM) version 2>/dev/null | sed -n '1s/^Terraform v//p')
ifneq ($(TERRAFORM_ACTUAL_VERSION),$(TERRAFORM_VERSION))
$(error Terraform $(TERRAFORM_VERSION) is required by .terraform-version; found $(TERRAFORM_ACTUAL_VERSION))
endif

# If your profile is AWS SSO-based, the Terraform provider can't always
# read the profile directly. Export credentials into env vars first.
CREDS = eval "$$(aws configure export-credentials --profile $(AWS_PROFILE) --format env)"
PLAN_JSON ?=

deploy: ## Deploy the starter (terraform init + apply)
	@$(CREDS) && cd terraform && $(TERRAFORM) init -input=false && $(TERRAFORM) apply -auto-approve

plan: ## Show what deploy would do
	@$(CREDS) && cd terraform && $(TERRAFORM) init -input=false && $(TERRAFORM) plan

test: ## Smoke test the deployed API
	@$(CREDS) && TERRAFORM="$(TERRAFORM)" bash test/intake.sh

policy-test: ## Test Rego guardrails against synthetic plans and optional PLAN_JSON
	bash scripts/policy-gate.sh "$(PLAN_JSON)"

audit-test: ## Verify Object Lock defaults and CloudTrail delivery after apply
	@$(CREDS) && TERRAFORM="$(TERRAFORM)" bash test/audit-evidence.sh

destroy: ## Tear it all down
	@$(CREDS) && cd terraform && $(TERRAFORM) destroy -auto-approve

fmt:
	cd terraform && $(TERRAFORM) fmt -recursive

creds: ## Print the active AWS identity (sanity check)
	@$(CREDS) && aws sts get-caller-identity
