.PHONY: deploy plan test destroy fmt creds

# Set AWS_PROFILE in your shell before running, or pass on the command line:
#   make deploy AWS_PROFILE=my-sandbox
AWS_PROFILE ?= default

# Resolve Terraform explicitly so make recipes work even if /bin/sh has a
# different PATH than the interactive zsh shell.
TERRAFORM := $(or \
	$(shell command -v terraform 2>/dev/null), \
	$(shell test -x "$(HOME)/.local/terraform-1.17.3/terraform" && echo "$(HOME)/.local/terraform-1.17.3/terraform"), \
	$(shell test -x /opt/homebrew/bin/terraform && echo /opt/homebrew/bin/terraform), \
	$(shell test -x /usr/local/bin/terraform && echo /usr/local/bin/terraform))

ifeq ($(strip $(TERRAFORM)),)
$(error Terraform not found. Install it or set TERRAFORM=/path/to/terraform)
endif

# If your profile is AWS SSO-based, the Terraform provider can't always
# read the profile directly. Export credentials into env vars first.
CREDS = eval "$$(aws configure export-credentials --profile $(AWS_PROFILE) --format env)"

deploy: ## Deploy the starter (terraform init + apply)
	@$(CREDS) && cd terraform && $(TERRAFORM) init -input=false && $(TERRAFORM) apply -auto-approve

plan: ## Show what deploy would do
	@$(CREDS) && cd terraform && $(TERRAFORM) init -input=false && $(TERRAFORM) plan

test: ## Smoke test the deployed API
	@$(CREDS) && cd terraform && API_URL=$$($(TERRAFORM) output -raw api_url) && \
		echo "POST $$API_URL" && \
		curl -sS -X POST "$$API_URL" \
			-H 'content-type: application/json' \
			-d '{"patient_id":"P-0001","fields":{"reason":"smoke-test"}}' \
		| python3 -m json.tool

destroy: ## Tear it all down
	@$(CREDS) && cd terraform && $(TERRAFORM) destroy -auto-approve

fmt:
	cd terraform && $(TERRAFORM) fmt -recursive

creds: ## Print the active AWS identity (sanity check)
	@$(CREDS) && aws sts get-caller-identity
