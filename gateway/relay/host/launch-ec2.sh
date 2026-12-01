#!/bin/bash
# Launch the relay host on EC2 in the older Fount account (us-east-1), with
# install.sh as user data, and attach the relay Elastic IP. No key pair, so
# there's no way in; read the pin with check-pin.sh afterwards.
#   AWS_PROFILE=<older account> gateway/relay/host/launch-ec2.sh
#
# Environment (each default is the prod relay's):
#   NAME     instance Name tag (fount-mail-relay)
#   SG_NAME  security group, made if missing (NAME)
#   ALLOC    Elastic IP allocation ID (eipalloc-08d450ea8ebaf9575)
#   TYPE     instance type (t4g.small)
#   ACCOUNT  if set, refuse unless AWS_PROFILE's account is this one
#   RELAY_CLIENT_PINS
#            replaces install.sh's committed pin in the user data, for a relay
#            serving another edge's send keyset; unset sends install.sh as committed
#
# The dev relay, in the same account:
#   AWS_PROFILE=default ACCOUNT=277707116697 NAME=fount-mail-relay-dev ALLOC=eipalloc-… \
#     TYPE=t4g.micro RELAY_CLIENT_PINS=<dev relay_client_pin> gateway/relay/host/launch-ec2.sh
set -euo pipefail
cd "$(dirname "$0")"
REGION=us-east-1
NAME=${NAME:-fount-mail-relay}
SG_NAME=${SG_NAME:-$NAME}
ALLOC=${ALLOC:-eipalloc-08d450ea8ebaf9575}
TYPE=${TYPE:-t4g.small}
# The prod relay shares its account with the dev relay, so another relay must
# bring its own address and pin.
if [ "$NAME" != fount-mail-relay ]; then
  [ "$ALLOC" != eipalloc-08d450ea8ebaf9575 ] || { echo "$NAME needs its own ALLOC" >&2; exit 1; }
  [ -n "${RELAY_CLIENT_PINS:-}" ] || { echo "$NAME needs its own RELAY_CLIENT_PINS" >&2; exit 1; }
fi
grep -qE '^RELAY_CLIENT_PINS=\$\{RELAY_CLIENT_PINS:-[0-9a-f]{64}' install.sh ||
  { echo "set RELAY_CLIENT_PINS in install.sh first" >&2; exit 1; }
git diff --quiet HEAD -- install.sh ||
  { echo "install.sh differs from the committed file" >&2; exit 1; }
userdata=install.sh
if [ -n "${RELAY_CLIENT_PINS+set}" ]; then
  [[ $RELAY_CLIENT_PINS =~ ^[0-9a-f]{64}(,[0-9a-f]{64})*$ ]] ||
    { echo "RELAY_CLIENT_PINS must be 64 hex each, comma-separated" >&2; exit 1; }
  userdata=$(mktemp)
  trap 'rm -f "$userdata"' EXIT
  sed -E "s/^(RELAY_CLIENT_PINS=\\\$\{RELAY_CLIENT_PINS:-)[0-9a-f]{64}(,[0-9a-f]{64})*\}/\1$RELAY_CLIENT_PINS}/" \
    install.sh >"$userdata"
  grep -qxF "RELAY_CLIENT_PINS=\${RELAY_CLIENT_PINS:-$RELAY_CLIENT_PINS}" "$userdata" ||
    { echo "couldn't set RELAY_CLIENT_PINS in the user data" >&2; exit 1; }
  echo "user data: install.sh with RELAY_CLIENT_PINS=$RELAY_CLIENT_PINS"
fi
if [ -n "${ACCOUNT:-}" ]; then
  got=$(aws sts get-caller-identity --query Account --output text)
  [ "$got" = "$ACCOUNT" ] || { echo "AWS_PROFILE is account $got, not $ACCOUNT" >&2; exit 1; }
fi

ami=$(aws ssm get-parameter --region $REGION --name /aws/service/debian/release/13/latest/arm64 \
  --query Parameter.Value --output text)
vpc=$(aws ec2 describe-vpcs --region $REGION --filters Name=is-default,Values=true \
  --query 'Vpcs[0].VpcId' --output text)
sg=$(aws ec2 describe-security-groups --region $REGION \
  --filters Name=group-name,Values=$SG_NAME Name=vpc-id,Values=$vpc \
  --query 'SecurityGroups[0].GroupId' --output text)
if [ "$sg" = None ]; then
  sg=$(aws ec2 create-security-group --region $REGION --vpc-id $vpc --group-name "$SG_NAME" \
    --description "Fount mail relay: 443 in (pinned mTLS), all out" --query GroupId --output text)
  aws ec2 authorize-security-group-ingress --region $REGION --group-id $sg \
    --protocol tcp --port 443 --cidr 0.0.0.0/0 >/dev/null
fi

id=$(aws ec2 run-instances --region $REGION --image-id $ami --instance-type $TYPE \
  --security-group-ids $sg --user-data "file://$userdata" \
  --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1 \
  --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=8,VolumeType=gp3,Encrypted=true}' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME}]" \
  --query 'Instances[0].InstanceId' --output text)
echo "instance $id $NAME ($ami, $TYPE)"
aws ec2 wait instance-running --region $REGION --instance-ids $id
aws ec2 associate-address --region $REGION --allocation-id $ALLOC --instance-id $id >/dev/null
ip=$(aws ec2 describe-addresses --region $REGION --allocation-ids $ALLOC --query 'Addresses[0].PublicIp' --output text)
echo "attached $ip. install.sh builds the relay (a few minutes), then:"
echo "  gateway/relay/host/check-pin.sh $ip:443"
