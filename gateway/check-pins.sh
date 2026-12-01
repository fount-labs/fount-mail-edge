#!/bin/bash
# Checks each gateway's client certificate against GATEWAY_CLIENT_PINS in
# tinfoil-config.yml. The secret goes straight into openssl, which prints only
# the public key, so the private key is never shown or written to disk.
#
#   gateway/check-pins.sh            # profile fount-mail-prod, gateways a and b
#   AWS_PROFILE=default SECRET_PREFIX=fount-mail-dev/gateway- \
#     gateway/check-pins.sh ../fount-mail-edge-dev/tinfoil-config.yml
#
# The argument is the config to check (default this repo's tinfoil-config.yml).
# SECRET_PREFIX is the secret name before a|b-client (default fount-mail/gateway-).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[ $# -le 1 ] || { echo "usage: $0 [tinfoil-config.yml]" >&2; exit 2; }
config=${1:-$here/../tinfoil-config.yml}
profile=${AWS_PROFILE:-fount-mail-prod}
prefix=${SECRET_PREFIX:-fount-mail/gateway-}
pins=$(sed -n 's/.*GATEWAY_CLIENT_PINS: "\([^"]*\)".*/\1/p' "$config")
[ -n "$pins" ] || { echo "no GATEWAY_CLIENT_PINS in $config" >&2; exit 1; }
status=0
for g in a b; do
  pin=$(aws --profile "$profile" --region us-east-1 secretsmanager get-secret-value \
      --secret-id "$prefix$g-client" --query SecretString --output text \
    | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER \
    | openssl dgst -sha256 -r | cut -d' ' -f1)
  if [[ ",$pins," == *",$pin,"* ]]; then
    echo "ok   gateway-$g $pin"
  else
    echo "FAIL gateway-$g $pin is not in GATEWAY_CLIENT_PINS" >&2
    status=1
  fi
done
exit $status
