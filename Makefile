# Project venv binaries, called by path. Exporting PATH is not enough: macOS make 3.81
# resolves simple recipe commands with its own PATH, not the exported one.
VENV   := .venv/bin
PYTHON := $(VENV)/python3
PYTEST := $(VENV)/pytest

.PHONY: help lint guard test security validate deploy clean setup pqc-watch pqc-probe check-evidence ai-style check-ja-headings check-sensitive check-supply-chain check-pinned-sha-exist check-recovery-results check-forensics-results check-deploy-existing-inputs

# Default target
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# -------------------------------------------------------------------
# Setup
# -------------------------------------------------------------------
setup: ## Install development dependencies (creates .venv if not present)
	@test -d .venv || python3 -m venv .venv
	.venv/bin/pip install -r requirements-dev.txt
	@echo "Activate with: source .venv/bin/activate"

# -------------------------------------------------------------------
# Validation
# -------------------------------------------------------------------
# cfn-lint exit code is a bitmask: 2 error, 4 warning, 8 informational (1 fatal). Warnings and
# informational findings pass; any error or fatal bit fails. `-le 12` also passed a run whose
# only finding was an error (exit 2), so it is not used. CI runs this target (`make lint`).
lint: ## Run cfn-lint on all templates
	$(VENV)/cfn-lint templates/*.yaml solutions/*/template.yaml shared/templates/*.yaml || test $$(($$? & 3)) -eq 0

# The templates cfn-guard evaluates: the same three globs as cfn-lint (CI runs `make guard`, so
# there is one list). tests/test_cfn_guard_coverage.py reads this line.
GUARD_GLOBS := templates/*.yaml solutions/*/template.yaml shared/templates/*.yaml
# Every template is evaluated even after one fails; the target ends non-zero if any did.
# Exit 5 (a rule file that does not parse) counts as a failure too. The old `|| true`
# turned both into a clean run.
guard: ## Run cfn-guard on all templates (non-zero if any template fails)
	@rc=0; n=0; \
	for tmpl in $(GUARD_GLOBS); do \
		if [ ! -f "$$tmpl" ]; then echo "No such template: $$tmpl"; rc=1; continue; fi; \
		echo "Checking $$tmpl..."; n=$$((n+1)); \
		cfn-guard validate --data "$$tmpl" --rules security/guard-rules/ --show-summary fail || rc=1; \
	done; \
	echo "cfn-guard evaluated $$n templates"; \
	exit $$rc

validate: ## Validate templates with AWS CloudFormation API (requires credentials)
	@for tmpl in templates/*.yaml; do \
		echo "Validating $$tmpl..."; \
		aws cloudformation validate-template --template-body "file://$$tmpl" --region ap-northeast-1; \
	done

# -------------------------------------------------------------------
# Testing
# -------------------------------------------------------------------
test: check-evidence ai-style check-ja-headings check-sensitive check-supply-chain check-recovery-results check-forensics-results ## Run all tests (cfn-lint + pytest + evidence + writing-quality + leak + supply-chain + recovery-numbers gates)
	$(VENV)/cfn-lint templates/*.yaml solutions/*/template.yaml shared/templates/*.yaml || test $$(($$? & 3)) -eq 0
	$(PYTEST) tests/ shared/tests/ -v --tb=short

# A claim that a vendor cannot do something, used as a design premise, with nobody
# having asked the vendor. Its own tests run first: this gate has been wrong four times
# so far -- a Japanese pattern that matched only the passive voice, a missing
# `does not expose`, a stale-baseline rule that failed every single-path run, and an
# empty ledger that blocked every commit on the day of adoption -- and a test found each
# one. A gate never seen to fail is not evidence that it runs.
check-evidence: ## Check evidence for claims that a vendor cannot do something
	$(PYTEST) scripts/tests/ --tb=short -q
	$(PYTHON) scripts/check_evidence_claims.py

# The writing-quality detector is a byte-for-byte copy of the Hub's tools/ai_style_rules.py;
# criteria live at the Hub doc linked from AGENTS.md. Gating (--fail): exits non-zero on any
# fail-tier finding (D1/D2/D5/D14). The fail-tier corpus is clean, so this is wired into `make
# test`. Warning-tier rules print counts and never gate. articles/* is the author's first-person
# blog and is excluded by design.
ai-style: ## Fail on fail-tier writing-quality findings (D1/D2/D5/D14); warnings print only
	$(PYTHON) tools/ai_style_rules.py docs/ --exclude 'articles/*' --fail

check-ja-headings: ## Fail when a Japanese section heading ends in a verb or question form (selftest first)
	$(PYTHON) scripts/check_ja_headings.py --selftest
	$(PYTHON) scripts/check_ja_headings.py docs README.md

# Generic leak detection over every tracked file. Environment-specific values are read
# from .sensitive-patterns.local (gitignored) when present; nothing real is tracked here.
check-sensitive: ## Fail on account IDs, public IPs, emails, or home paths in tracked files
	$(PYTHON) scripts/check_sensitive_patterns.py --tracked

# Published recovery-measurement numbers against the tracked aggregate (benchmarks/recovery/results/).
# Reads no raw record, so it runs in CI and in a worktree. The matching pytest cases are in
# tests/test_recovery_summarize.py.
check-recovery-results: ## Fail when a number in the recovery results documents differs from the tracked aggregate
	$(PYTHON) -m benchmarks.recovery.summarize --check
# The same check for the forensics results (benchmarks/forensics/results/). Also reads no raw record; with no
# aggregate and no document yet it is clean. The matching pytest cases are in tests/test_forensics_summarize.py.
check-forensics-results: ## Fail when a number in the forensics results documents differs from the tracked aggregate
	$(PYTHON) -m benchmarks.forensics.summarize --check
# Post-quantum watch (docs/data-protection/post-quantum-cryptography.md). Both read public pages over the network, so
# they are not part of `make test`; the offline checks of the watchlist run as pytest cases (tests/test_pqc_watch.py).
pqc-watch: ## Compare the watched PQC sources with the accepted state (network; exit 1 = changed, 2 = unreadable)
	$(PYTHON) scripts/pqc_watch.py check
pqc-probe: ## Offer only the hybrid TLS group to the AWS endpoints (needs OpenSSL 3.5 or later)
	$(PYTHON) scripts/pqc_watch.py probe

# Supply-chain gates: one subcommand per module in scripts/supply_chain_checks/. The selftest
# runs first and must see each subcommand fail on its fixtures in scripts/tests/fixtures/
# supply_chain/, because a gate never seen to fail is not evidence that it runs.
check-supply-chain: ## Fail on supply-chain policy violations (selftest first)
	$(PYTHON) scripts/check_supply_chain.py --selftest
	$(PYTHON) scripts/check_supply_chain.py

# Asks GitHub whether each SHA pinned in .github/workflows exists (needs the network and
# GITHUB_TOKEN or GH_TOKEN). Deliberately NOT a prerequisite of `test` or `check-supply-chain`:
# those stay offline. Exit 1 = a SHA does not exist, 2 = the check could not run.
check-pinned-sha-exist: ## Ask GitHub that pinned Action SHAs exist (network + token; not in `make test`)
	$(PYTHON) scripts/check_pinned_sha_exist.py

test-cov: ## Run tests with coverage report
	$(PYTEST) tests/ shared/tests/ -v --cov=solutions --cov-report=term-missing --cov-fail-under=80

# Read-only adversarial configuration probe (docs/ontap-native/adversarial-configuration-probe.md).
# Needs the network (an SSM port forward to the management endpoint) and AWS credentials, so it is
# NOT part of `make test`. Exit 2 means a finding at or above FAIL_ON; exit 3 means the run stopped.
BASE_URL ?= https://localhost:18443
FAIL_ON ?= high
OUT ?= config-probe.json
.PHONY: probe-config
probe-config: ## Run the read-only configuration probe (network; BASE_URL FINGERPRINT FS_ID SECRET_ID OUT)
	@test -n "$(FINGERPRINT)" && test -n "$(FS_ID)" && test -n "$(SECRET_ID)" || \
		{ echo "set FINGERPRINT, FS_ID and SECRET_ID (BASE_URL defaults to $(BASE_URL))"; exit 64; }
	@test -x .venv-probe/bin/python || { python3.12 -m venv .venv-probe && .venv-probe/bin/pip install -q -r solutions/config-probe/requirements.txt; }
	.venv-probe/bin/python solutions/config-probe/probe.py --base-url "$(BASE_URL)" --fingerprint "$(FINGERPRINT)" \
		--file-system-id "$(FS_ID)" --secret-id "$(SECRET_ID)" --fail-on "$(FAIL_ON)" --out "$(OUT)"
# -------------------------------------------------------------------
# Security
# -------------------------------------------------------------------
security: guard ## Run security checks (cfn-guard + gitleaks + checkov)
	gitleaks detect --config .gitleaks.toml --no-git --source . --verbose
	$(VENV)/checkov -d templates/ --framework cloudformation --quiet --baseline templates/.checkov.baseline

# -------------------------------------------------------------------
# Deploy
# -------------------------------------------------------------------
ENV ?= dev
STACK_NAME ?= fsxn-cyber-resilience-network-$(ENV)
REGION ?= ap-northeast-1

deploy: lint ## Deploy network stack (ENV=dev|staging|production)
	aws cloudformation deploy \
		--template-file templates/network.yaml \
		--stack-name $(STACK_NAME) \
		--parameter-overrides file://parameters/$(ENV).json \
		--region $(REGION) \
		--capabilities CAPABILITY_NAMED_IAM \
		--tags Project=fsxn-cyber-resilience Environment=$(ENV) ManagedBy=cloudformation

# Stack names follow one rule, the same as scripts/deploy.sh: <ProjectName>-<network|storage|events>-<Environment>.
# The queue, topic, role and function names and the CloudFormation export names inside the
# templates also carry ProjectName and Environment, so a second stack of the same kind with the
# same two values collides on those names whatever its stack name is. To keep two copies in one
# account and Region, change ProjectName or Environment.
#
# The Lambda packages. scripts/package-lambdas.sh --upload --bucket <bucket> uploads each zip to
# s3://<bucket>/<prefix>/<zip name> and writes lambda-packages/manifest.json with the zip names.
# event-driven.yaml reads the object at <LambdaArtifactPrefix>/<S3Key parameter>, so the two key
# parameters take the zip names from the manifest, not a path. The prefix variable is the one
# package-lambdas.sh reads. Without a value of their own, the two keys come from the manifest.
LAMBDA_ARTIFACT_PREFIX ?= lambda-packages
LAMBDA_MANIFEST ?= lambda-packages/manifest.json
EVENT_TRANSFORMER_S3_KEY ?= $(shell test -f "$(LAMBDA_MANIFEST)" && python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["event-transformer"])' "$(LAMBDA_MANIFEST)" 2>/dev/null)
QUARANTINE_ACTION_S3_KEY ?= $(shell test -f "$(LAMBDA_MANIFEST)" && python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["quarantine-action"])' "$(LAMBDA_MANIFEST)" 2>/dev/null)
# event-driven.yaml parameters added with the event-driven hardening. The defaults are the
# template defaults; .env may override them (env.example lists them).
ONTAP_TLS_VERIFY ?= true
AUTO_QUARANTINE_ENABLED ?= true
SCAN_RESULT_TOPIC_ARNS ?=
FALLBACK_NOTIFICATION_EMAIL ?=
# The quarantine Lambda reads one existing secret, given to event-driven.yaml as the full ARN
# (FsxAdminSecretArn). The secret's name is free and the stack creates no secret. The pattern is
# the template's AllowedPattern for that parameter: the pre-flight applies it before any AWS call,
# so a wildcard or an ARN without the six-character suffix stops here and not at the second stack.
# tests/test_deploy_inputs.py compares the two patterns. `$$` is a literal `$` in a Make variable.
FSX_ADMIN_SECRET_ARN_PATTERN := ^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$$

# Runs before any AWS call, so a missing value stops deploy-existing before the network stack is
# created. Each message says where the value comes from. tests/test_deploy_inputs.py derives the
# variables that feed required template parameters and empties each one to see this target fail.
check-deploy-existing-inputs: ## Fail before any AWS call when a value deploy-existing needs is missing
	@rc=0; \
	need() { [ -n "$$2" ] || { echo "ERROR: $$1 is not set. $$3" >&2; rc=1; }; }; \
	need PROJECT_NAME "$(PROJECT_NAME)" "Set it in .env (copy env.example), then run: source .env"; \
	need ENVIRONMENT "$(ENVIRONMENT)" "Use dev, staging or production. Set it in .env, then run: source .env"; \
	need AWS_REGION "$(AWS_REGION)" "Set it in .env, then run: source .env"; \
	need AVAILABILITY_ZONE_1 "$(AVAILABILITY_ZONE_1)" "Name of an Availability Zone in the Region, for example the zone of EXISTING_SUBNET_COMPUTE_1. network.yaml requires it even for an existing VPC. Set it in .env"; \
	need AVAILABILITY_ZONE_2 "$(AVAILABILITY_ZONE_2)" "Name of a second Availability Zone in the Region. Set it in .env"; \
	need LAMBDA_ARTIFACT_BUCKET "$(LAMBDA_ARTIFACT_BUCKET)" "S3 bucket that holds the Lambda zips. Create it and upload with: ./scripts/package-lambdas.sh --upload --bucket <bucket> (docs/quickstart-deployment.md, Steps 2 and 3)"; \
	need EVENT_TRANSFORMER_S3_KEY "$(EVENT_TRANSFORMER_S3_KEY)" "Zip name of event-transformer. It is read from $(LAMBDA_MANIFEST), which ./scripts/package-lambdas.sh writes; run it first or set the zip name by hand"; \
	need QUARANTINE_ACTION_S3_KEY "$(QUARANTINE_ACTION_S3_KEY)" "Zip name of quarantine-action. It is read from $(LAMBDA_MANIFEST), which ./scripts/package-lambdas.sh writes; run it first or set the zip name by hand"; \
	need FSX_ADMIN_SECRET_ARN "$(FSX_ADMIN_SECRET_ARN)" "Full ARN of the existing Secrets Manager secret that holds the fsxadmin credentials of the file system to protect. The stack creates no secret and the name is free. Create the secret first with create-secret and the tag FileSystemId (every file system has an fsxadmin user, and the tag tells the secrets apart); create-secret prints the ARN (docs/deployment-guide-existing-fsxn.md, Step 3). Set it in .env"; \
	if [ "$(ONTAP_TLS_VERIFY)" = "true" ]; then \
		if [ ! -f "$(LAMBDA_MANIFEST)" ]; then \
			echo "WARNING: ONTAP_TLS_VERIFY is true and $(LAMBDA_MANIFEST) is absent, so the CA bundle in the quarantine zip cannot be checked here. A zip without it fails every quarantine with FileNotFoundError" >&2; \
		elif ! grep -q '"fsx-ca-bundle-sha256"' "$(LAMBDA_MANIFEST)"; then \
			echo "ERROR: ONTAP_TLS_VERIFY is true but $(LAMBDA_MANIFEST) records no CA bundle, so every quarantine would fail with FileNotFoundError. Package with ./scripts/package-lambdas.sh --upload --bucket <bucket> --with-ca-bundle --region $(AWS_REGION), or set ONTAP_TLS_VERIFY=false" >&2; rc=1; \
		fi; \
	fi; \
	[ -z "$(FSX_ADMIN_SECRET_ARN)" ] || printf '%s\n' "$(FSX_ADMIN_SECRET_ARN)" | grep -Eq '$(FSX_ADMIN_SECRET_ARN_PATTERN)' || { echo "ERROR: FSX_ADMIN_SECRET_ARN is $(FSX_ADMIN_SECRET_ARN), which is not the full ARN of one secret. event-driven.yaml accepts arn:<partition>:secretsmanager:<region>:<account>:secret:<name>-<six characters>, with no wildcard. create-secret prints the full ARN" >&2; rc=1; }; \
	exit $$rc

deploy-existing: check-deploy-existing-inputs lint ## Deploy the network and event-driven stacks using an existing VPC/FSx (requires .env; see env.example)
	@test -f .env || (echo "ERROR: .env file not found. Copy env.example to .env and fill in values." && exit 1)
	aws cloudformation deploy \
		--template-file templates/network.yaml \
		--stack-name $(PROJECT_NAME)-network-$(ENVIRONMENT) \
		--parameter-overrides \
			ProjectName=$(PROJECT_NAME) \
			Environment=$(ENVIRONMENT) \
			AvailabilityZone1=$(AVAILABILITY_ZONE_1) \
			AvailabilityZone2=$(AVAILABILITY_ZONE_2) \
			UseExistingVpc=$(USE_EXISTING_VPC) \
			ExistingVpcId=$(EXISTING_VPC_ID) \
			ExistingSubnetFsx1Id=$(EXISTING_SUBNET_FSX_1) \
			ExistingSubnetFsx2Id=$(EXISTING_SUBNET_FSX_2) \
			ExistingSubnetCompute1Id=$(EXISTING_SUBNET_COMPUTE_1) \
			ExistingSubnetCompute2Id=$(EXISTING_SUBNET_COMPUTE_2) \
			ExistingSgFsxId=$(EXISTING_SG_FSX) \
			ExistingSgLambdaId=$(EXISTING_SG_LAMBDA) \
			ExistingActiveDirectoryId=$(EXISTING_AD_ID) \
		--region $(AWS_REGION) \
		--capabilities CAPABILITY_NAMED_IAM \
		--no-fail-on-empty-changeset \
		--tags Project=$(PROJECT_NAME) Environment=$(ENVIRONMENT) ManagedBy=cloudformation
	@echo "Network stack deployed (existing VPC mode)."
	@echo "Deploying event-driven stack..."
	aws cloudformation deploy \
		--template-file templates/event-driven.yaml \
		--stack-name $(PROJECT_NAME)-events-$(ENVIRONMENT) \
		--parameter-overrides \
			ProjectName=$(PROJECT_NAME) \
			Environment=$(ENVIRONMENT) \
			NotificationEmail=$(NOTIFICATION_EMAIL) \
			LambdaArtifactBucket=$(LAMBDA_ARTIFACT_BUCKET) \
			LambdaArtifactPrefix=$(LAMBDA_ARTIFACT_PREFIX) \
			EventTransformerS3Key=$(EVENT_TRANSFORMER_S3_KEY) \
			QuarantineActionS3Key=$(QUARANTINE_ACTION_S3_KEY) \
			FsxAdminSecretArn=$(FSX_ADMIN_SECRET_ARN) \
			FsxManagementEndpoint=$(FSX_MANAGEMENT_ENDPOINT) \
			FallbackNotificationEmail=$(FALLBACK_NOTIFICATION_EMAIL) \
			ScanResultTopicArns=$(SCAN_RESULT_TOPIC_ARNS) \
			OntapTlsVerify=$(ONTAP_TLS_VERIFY) \
			AutoQuarantineEnabled=$(AUTO_QUARANTINE_ENABLED) \
		--s3-bucket $(LAMBDA_ARTIFACT_BUCKET) \
		--s3-prefix templates \
		--region $(AWS_REGION) \
		--capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND \
		--no-fail-on-empty-changeset \
		--tags Project=$(PROJECT_NAME) Environment=$(ENVIRONMENT) ManagedBy=cloudformation
	@echo "Event-driven stack deployed."
	@echo ""
	@echo "Next steps:"
	@echo "  1. Deploy storage stack: make deploy-storage-existing"

# storage.yaml requires FsxAdminPassword, but only a new file system reads it. This target passes a
# placeholder, which is why it refuses USE_EXISTING_FSX other than true: the placeholder must never
# become the password of a file system that is created. The real password goes in Secrets Manager.
deploy-storage-existing: ## Deploy storage stack with existing FSx for ONTAP (USE_EXISTING_FSX=true only)
	@test "$(USE_EXISTING_FSX)" = "true" || { echo "ERROR: USE_EXISTING_FSX must be true. This target passes a placeholder as FsxAdminPassword and would give it to a new file system." >&2; exit 1; }
	@test -f .env || (echo "ERROR: .env file not found." && exit 1)
	aws cloudformation deploy \
		--template-file templates/storage.yaml \
		--stack-name $(PROJECT_NAME)-storage-$(ENVIRONMENT) \
		--parameter-overrides \
			ProjectName=$(PROJECT_NAME) \
			Environment=$(ENVIRONMENT) \
			UseExistingFileSystem=$(USE_EXISTING_FSX) \
			ExistingFileSystemId=$(EXISTING_FS_ID) \
			ExistingManagementEndpoint=$(EXISTING_MANAGEMENT_ENDPOINT) \
			ExistingSvmId=$(EXISTING_SVM_ID) \
			ExistingVolumeId=$(EXISTING_VOLUME_ID) \
			FsxAdminPassword=not-used-for-existing-fsx \
		--region $(AWS_REGION) \
		--capabilities CAPABILITY_NAMED_IAM \
		--no-fail-on-empty-changeset \
		--tags Project=$(PROJECT_NAME) Environment=$(ENVIRONMENT) ManagedBy=cloudformation
	@echo "Storage stack deployed (existing FSx for ONTAP mode)."

deploy-status: ## Check deployment status
	aws cloudformation describe-stacks \
		--stack-name $(STACK_NAME) \
		--region $(REGION) \
		--query 'Stacks[0].StackStatus' \
		--output text

destroy: ## Delete the stack (USE WITH CAUTION)
	@echo "WARNING: This will delete stack $(STACK_NAME) in $(REGION)"
	@read -p "Are you sure? [y/N] " confirm && [ "$$confirm" = "y" ] && \
		aws cloudformation delete-stack --stack-name $(STACK_NAME) --region $(REGION) || \
		echo "Aborted."

# -------------------------------------------------------------------
# Cleanup
# -------------------------------------------------------------------
clean: ## Remove generated files
	find . -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name '.pytest_cache' -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete 2>/dev/null || true
	rm -rf .mypy_cache/ htmlcov/ .coverage

# -------------------------------------------------------------------
# Cross-repo agent harness
# -------------------------------------------------------------------
.PHONY: cross-repo-agent

cross-repo-agent: test ## Run quality gates for a local supervisor script
	@mkdir -p docs/agent/notifications
	@echo "cross-repo-agent: gates passed."
