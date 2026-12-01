#!/bin/bash
# Deploys or updates one gateway stack, in fount-mail-prod unless told otherwise.
#
#   gateway/deploy.sh a v0.1.0     # tunnels to edge release v0.1.0
#   gateway/deploy.sh b v0.0.0     # parked: no release matches, so no tunnel and no ACME
#
# Environment (each default is prod's):
#   AWS_PROFILE    profile to deploy with (fount-mail-prod)
#   ACCOUNT        if set, refuse unless the profile's account is this one
#   STACK_PREFIX   stack name before a|b (fount-mail-gateway-)
#   SECRET_PREFIX  client certificate secret before a|b-client (fount-mail/gateway-)
#   ENCLAVE_HOST, ENCLAVE_REPO
#                  the edge to tunnel to; set both or neither. Unset leaves the
#                  stack's value, which is template.yml's prod edge on a new stack
#   RELAY_CLIENT_PINS
#                  overrides template.yml's RelayClientPins; must be empty for an
#                  ENCLAVE_REPO other than template.yml's, which has the relay source
#
# The dev gateways share the default account with the dev relay:
#   AWS_PROFILE=default ACCOUNT=277707116697 STACK_PREFIX=fount-mail-dev-gateway- \
#     SECRET_PREFIX=fount-mail-dev/gateway- ENCLAVE_HOST=dev-edge.fount.containers.tinfoil.dev \
#     ENCLAVE_REPO=fount-labs/fount-mail-edge-dev gateway/deploy.sh a v0.1.0
set -euo pipefail
[[ $# -eq 2 && $1 =~ ^[ab]$ && $2 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 a|b vX.Y.Z" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
profile=${AWS_PROFILE:-fount-mail-prod}
stack=${STACK_PREFIX:-fount-mail-gateway-}$1
secret=${SECRET_PREFIX:-fount-mail/gateway-}$1-client
zone=us-east-1a; [ "$1" = b ] && zone=us-east-1b
# `cloudformation deploy` keeps a stack's previous value for any parameter not
# passed, so a changed Default would never reach a running stack. The relay's
# settings are passed from template.yml every time, so the committed pin is the
# one deployed.
param() { awk -v k="  $1:" '$0 ~ "^"k {f=1} f && /Default:/ {sub(/ #.*/, ""); gsub(/"/, ""); print $2; exit}' "$here/template.yml"; }
relay_pins=${RELAY_CLIENT_PINS-$(param RelayClientPins)}
enclave=()
if [ -n "${ENCLAVE_HOST:-}${ENCLAVE_REPO:-}" ]; then
  [ -n "${ENCLAVE_HOST:-}" ] && [ -n "${ENCLAVE_REPO:-}" ] ||
    { echo "set ENCLAVE_HOST and ENCLAVE_REPO together" >&2; exit 2; }
  # The gateway relay fetches its source from EnclaveRepo at EdgeReleaseTag.
  [ "$ENCLAVE_REPO" = "$(param EnclaveRepo)" ] || [ -z "$relay_pins" ] ||
    { echo "$ENCLAVE_REPO holds no relay source; set RELAY_CLIENT_PINS= (empty)" >&2; exit 2; }
  enclave=(EnclaveHost="$ENCLAVE_HOST" EnclaveRepo="$ENCLAVE_REPO")
fi
if [ -n "${ACCOUNT:-}" ]; then
  got=$(aws sts get-caller-identity --profile "$profile" --query Account --output text)
  [ "$got" = "$ACCOUNT" ] || { echo "profile $profile is account $got, not $ACCOUNT" >&2; exit 1; }
fi
aws cloudformation deploy \
  --template-file "$here/template.yml" \
  --stack-name "$stack" \
  --capabilities CAPABILITY_IAM \
  --profile "$profile" --region us-east-1 \
  --no-fail-on-empty-changeset \
  --parameter-overrides Zone="$zone" EdgeReleaseTag="$2" ClientCertSecret="$secret" \
    RelayClientPins="$relay_pins" RelayPort="$(param RelayPort)" \
    GoVersion="$(param GoVersion)" GoSha256="$(param GoSha256)" ${enclave[@]+"${enclave[@]}"}
aws cloudformation describe-stacks --stack-name "$stack" \
  --profile "$profile" --region us-east-1 \
  --query 'Stacks[0].Outputs[?OutputKey==`PublicIp`].OutputValue' --output text
