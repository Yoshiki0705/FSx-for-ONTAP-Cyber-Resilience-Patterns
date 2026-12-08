#!/usr/bin/env bash
# Deploy FSx for ONTAP Cyber Resilience stacks.
#
# Usage:
#   ./scripts/deploy.sh [ENV] [STACK]
#
# Examples:
#   ./scripts/deploy.sh dev                # Deploy all stacks to dev
#   ./scripts/deploy.sh dev network        # Deploy only network stack
#   ./scripts/deploy.sh dev package        # Package Lambdas only
#   ./scripts/deploy.sh production all     # Deploy all to production (confirms)

#
# Environment:
#   FSX_ADMIN_PASSWORD      fsxadmin password for a NEW file system (storage, all). Read from
#                           this variable when set; otherwise prompted without echo on a terminal.
#                           Never printed. Not used for an existing file system: use
#                           `make deploy-storage-existing` for that.
#   LAMBDA_ARTIFACT_BUCKET  S3 bucket for Lambda zips. When set, package/all upload to it.
set -euo pipefail
# The password must never reach a trace: keep xtrace off even if the caller exported SHELLOPTS.
set +x

# -------------------------------------------------------------------
# Configuration
# -------------------------------------------------------------------
if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    echo "Usage: $0 [ENV] [STACK]"
    echo ""
    echo "  ENV    Target environment: dev | staging | production (default: dev)"
    echo "  STACK  Stack to deploy (default: all):"
    echo "           package       — Package Lambda functions only"
    echo "           network       — Network stack (VPC, subnets, SGs)"
    echo "           storage       — Storage stack (FSx for ONTAP, KMS)"
    echo "           events        — Event-driven stack (SQS, EventBridge, Step Functions)"
    echo "           scanning      — Scanning stack (EC2 scanners)"
    echo "           observability — Observability stack (Dashboard, alarms)"
    echo "           all           — All stacks in dependency order"
    echo ""
    echo "  Environment:"
    echo "    FSX_ADMIN_PASSWORD      fsxadmin password for a new file system (storage, all)."
    echo "                            Prompted without echo on a terminal when unset."
    echo "    LAMBDA_ARTIFACT_BUCKET  When set, package and all upload the zips to it."
    echo ""
    echo "  Deploy order: package → network → storage → events → scanning → observability"
    exit 0
fi

ENV="${1:-dev}"
STACK="${2:-all}"
REGION="${AWS_REGION:-ap-northeast-1}"
PROJECT_NAME="fsxn-cyber-resilience"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

# -------------------------------------------------------------------
# Functions
# -------------------------------------------------------------------
log_info()  { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }

validate_env() {
    if [[ ! "$ENV" =~ ^(dev|staging|production)$ ]]; then
        log_error "Invalid environment: $ENV (must be dev|staging|production)"
        exit 1
    fi
}

confirm_production() {
    if [[ "$ENV" == "production" ]]; then
        log_warn "You are deploying to PRODUCTION!"
        read -rp "Type 'yes' to confirm: " confirm
        if [[ "$confirm" != "yes" ]]; then
            log_info "Aborted."
            exit 0
        fi
    fi
}

check_prerequisites() {
    log_info "Checking prerequisites..."

    if ! command -v aws &>/dev/null; then
        log_error "AWS CLI not found. Install: https://aws.amazon.com/cli/"
        exit 1
    fi

    if ! aws sts get-caller-identity --region "$REGION" &>/dev/null; then
        log_error "AWS credentials not configured or expired."
        exit 1
    fi

    local identity
    identity=$(aws sts get-caller-identity --region "$REGION" --output json)
    log_info "Deploying as: $(echo "$identity" | python3 -c 'import sys,json; print(json.load(sys.stdin)["Arn"])')"
}

lint_templates() {
    log_info "Linting templates..."
    cd "$PROJECT_DIR"
    if command -v cfn-lint &>/dev/null; then
        cfn-lint templates/*.yaml || test $? -le 12
    else
        log_warn "cfn-lint not found, skipping lint."
    fi
}

wait_for_stack() {
    local stack_name="$1"
    log_info "Waiting for stack: $stack_name..."
    if ! aws cloudformation wait stack-create-complete \
        --stack-name "$stack_name" --region "$REGION" 2>/dev/null; then
        # Try update-complete if create-complete fails (stack may already exist)
        aws cloudformation wait stack-update-complete \
            --stack-name "$stack_name" --region "$REGION" 2>/dev/null || true
    fi
}

deploy_stack() {
    local stack_name="$1"
    local template="$2"
    shift 2
    local extra_params=("$@")

    log_info "Deploying stack: $stack_name ($template)"

    local cmd=(
        aws cloudformation deploy
        --template-file "$PROJECT_DIR/templates/$template"
        --stack-name "$stack_name"
        --region "$REGION"
        # event-driven.yaml uses the SAM transform, which needs CAPABILITY_AUTO_EXPAND;
        # without it the deploy is refused. The other templates do not need it.
        --capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND
        --no-fail-on-empty-changeset
        --tags
            "Project=$PROJECT_NAME"
            "Environment=$ENV"
            "ManagedBy=cloudformation"
    )

    # CloudFormation refuses a template body over 51,200 bytes; event-driven.yaml is larger,
    # so the template goes through the artifact bucket when one is set.
    if [[ -n "${LAMBDA_ARTIFACT_BUCKET:-}" ]]; then
        cmd+=(--s3-bucket "$LAMBDA_ARTIFACT_BUCKET" --s3-prefix templates)
    fi
    if [[ ${#extra_params[@]} -gt 0 ]]; then
        cmd+=(--parameter-overrides "${extra_params[@]}")
    fi

    if ! "${cmd[@]}"; then
        log_error "Stack deployment failed: $stack_name"
        log_error "Check: aws cloudformation describe-stack-events --stack-name $stack_name --region $REGION"
        exit 1
    fi

    log_info "Stack $stack_name deployed successfully."
}

package_lambdas() {
    # The quarantine Lambda verifies the ONTAP management endpoint's TLS certificate against the
    # Amazon FSx CA bundle when the events stack's OntapTlsVerify is true (the default), so the
    # bundle is always packed: from ONTAP_CA_BUNDLE_FILE when set (no network), otherwise the
    # bundle of $REGION downloaded from the URL the AWS documentation gives.
    local bundle_args=(--with-ca-bundle --region "$REGION")
    if [[ -n "${ONTAP_CA_BUNDLE_FILE:-}" ]]; then
        bundle_args=(--ca-bundle-file "$ONTAP_CA_BUNDLE_FILE")
    fi
    # package-lambdas.sh uploads only with --upload, and the events stack reads the zips from
    # LAMBDA_ARTIFACT_BUCKET, so upload whenever the bucket is known.
    if [[ -n "${LAMBDA_ARTIFACT_BUCKET:-}" ]]; then
        log_info "Packaging Lambda functions and uploading to s3://${LAMBDA_ARTIFACT_BUCKET}..."
        "${SCRIPT_DIR}/package-lambdas.sh" --upload "${bundle_args[@]}"
    else
        log_info "Packaging Lambda functions (LAMBDA_ARTIFACT_BUCKET not set: nothing is uploaded)..."
        "${SCRIPT_DIR}/package-lambdas.sh" "${bundle_args[@]}"
    fi
}

deploy_network() {
    local params_file="$PROJECT_DIR/parameters/${ENV}.json"
    if [[ -f "$params_file" ]]; then
        deploy_stack "${PROJECT_NAME}-network-${ENV}" "network.yaml" \
            "file://$params_file"
    else
        deploy_stack "${PROJECT_NAME}-network-${ENV}" "network.yaml"
    fi
}

# fsxadmin password for a new file system. storage.yaml has no default for FsxAdminPassword, so
# without a value the deployment cannot succeed. Never echoed, never logged.
FSX_PASSWORD=""
PLACEHOLDER_PASSWORD="not-used-for-existing-fsx"

load_admin_password() {
    local value="${FSX_ADMIN_PASSWORD:-}"
    if [[ -z "$value" ]]; then
        if [[ -t 0 ]]; then
            read -rsp "fsxadmin password for the new file system (8-50 characters, not echoed): " value
            echo "" >&2
        else
            log_error "FSX_ADMIN_PASSWORD is required to create a new file system (storage, all)."
            log_error "Set it in the environment, or run from a terminal to be prompted."
            log_error "For an existing file system use: make deploy-storage-existing (USE_EXISTING_FSX=true)."
            exit 1
        fi
    fi
    if [[ ${#value} -lt 8 || ${#value} -gt 50 ]]; then
        log_error "The fsxadmin password must be 8-50 characters (the value is not shown)."
        exit 1
    fi
    if [[ "$value" == "$PLACEHOLDER_PASSWORD" ]]; then
        log_error "That value is the placeholder for existing file systems, not a password."
        exit 1
    fi
    FSX_PASSWORD="$value"
}

deploy_storage() {
    deploy_stack "${PROJECT_NAME}-storage-${ENV}" "storage.yaml" \
        "ProjectName=$PROJECT_NAME" "Environment=$ENV" \
        "FsxAdminPassword=$FSX_PASSWORD"
}

deploy_events() {
    # Requires Lambda artifacts — check manifest exists
    local manifest="$PROJECT_DIR/lambda-packages/manifest.json"
    if [[ ! -f "$manifest" ]]; then
        log_warn "Lambda packages not found. Running package step..."
        package_lambdas
    fi

    local bucket="${LAMBDA_ARTIFACT_BUCKET:-}"
    if [[ -z "$bucket" ]]; then
        log_error "LAMBDA_ARTIFACT_BUCKET env var required for events stack deployment."
        log_error "Set it to the S3 bucket containing Lambda packages."
        exit 1
    fi

    local secret_arn="${FSX_ADMIN_SECRET_ARN:-}"
    if [[ -z "$secret_arn" ]]; then
        log_error "FSX_ADMIN_SECRET_ARN env var required for events stack deployment."
        log_error "Set it to the full ARN of the existing fsxadmin secret of the file system to protect."
        log_error "Check the secret's FileSystemId tag first: every file system has an fsxadmin user."
        exit 1
    fi

    # With TLS verification on, a package without the CA bundle deploys fine and then
    # fails every quarantine with FileNotFoundError. Refuse that before any AWS call.
    local tls_verify="${ONTAP_TLS_VERIFY:-true}"
    if [[ "$tls_verify" == "true" ]] && \
        ! python3 -c "import json,sys; sys.exit(0 if json.load(open('$manifest')).get('fsx-ca-bundle-sha256') else 1)"; then
        log_error "$manifest has no fsx-ca-bundle-sha256, so the quarantine package has no CA bundle."
        log_error "Run ./scripts/deploy.sh $ENV package (packs the bundle), or set ONTAP_TLS_VERIFY=false."
        exit 1
    fi
    deploy_stack "${PROJECT_NAME}-events-${ENV}" "event-driven.yaml" \
        "ProjectName=$PROJECT_NAME" \
        "Environment=$ENV" \
        "LambdaArtifactBucket=$bucket" \
        "LambdaArtifactPrefix=${LAMBDA_ARTIFACT_PREFIX:-lambda-packages}" \
        "EventTransformerS3Key=$(python3 -c "import json; print(json.load(open('$manifest'))['event-transformer'])")" \
        "QuarantineActionS3Key=$(python3 -c "import json; print(json.load(open('$manifest'))['quarantine-action'])")" \
        "FsxAdminSecretArn=$secret_arn" \
        "FsxManagementEndpoint=${FSX_MANAGEMENT_ENDPOINT:-}" \
        "NotificationEmail=${NOTIFICATION_EMAIL:-}" \
        "FallbackNotificationEmail=${FALLBACK_NOTIFICATION_EMAIL:-}" \
        "ScanResultTopicArns=${SCAN_RESULT_TOPIC_ARNS:-}" \
        "OntapTlsVerify=$tls_verify" \
        "AutoQuarantineEnabled=${AUTO_QUARANTINE_ENABLED:-true}"
}

deploy_scanning() {
    deploy_stack "${PROJECT_NAME}-scanning-${ENV}" "scanning.yaml" \
        "ProjectName=$PROJECT_NAME" "Environment=$ENV"
}

deploy_observability() {
    local sns_arn
    sns_arn=$(aws cloudformation describe-stacks \
        --stack-name "${PROJECT_NAME}-events-${ENV}" \
        --region "$REGION" \
        --query "Stacks[0].Outputs[?OutputKey=='SecurityAlertTopicArn'].OutputValue" \
        --output text 2>/dev/null || echo "")

    if [[ -z "$sns_arn" ]]; then
        log_warn "SecurityAlertTopicArn not found (events stack may not be deployed)."
        log_warn "Deploying observability without alarm actions."
        sns_arn="arn:aws:sns:${REGION}:123456789012:placeholder"
    fi

    deploy_stack "${PROJECT_NAME}-observability-${ENV}" "observability.yaml" \
        "ProjectName=$PROJECT_NAME" "Environment=$ENV" "SecurityAlertTopicArn=$sns_arn"
}

# -------------------------------------------------------------------
# Main
# -------------------------------------------------------------------
validate_env
confirm_production

# Ask for the password before any stack is touched, so "all" cannot fail halfway at storage.
if [[ "$STACK" == "storage" || "$STACK" == "all" ]]; then
    load_admin_password
fi
if [[ "$STACK" != "package" ]]; then
    check_prerequisites
    lint_templates
fi

case "$STACK" in
    package)
        package_lambdas
        ;;
    network)
        deploy_network
        ;;
    storage)
        deploy_storage
        ;;
    events|event-driven)
        deploy_events
        ;;
    scanning)
        deploy_scanning
        ;;
    observability)
        deploy_observability
        ;;
    all)
        package_lambdas
        deploy_network
        wait_for_stack "${PROJECT_NAME}-network-${ENV}"
        deploy_storage
        wait_for_stack "${PROJECT_NAME}-storage-${ENV}"
        deploy_events
        wait_for_stack "${PROJECT_NAME}-events-${ENV}"
        deploy_scanning
        deploy_observability
        ;;
    *)
        log_error "Unknown stack: $STACK"
        log_error "Valid: package | network | storage | events | scanning | observability | all"
        exit 1
        ;;
esac

echo ""
log_info "Deployment complete for $ENV ($STACK)."
