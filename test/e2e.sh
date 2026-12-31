#!/usr/bin/env bash
# End-to-end test: OpenBao signs host and user certificates, two real sshd
# servers trust them, and plain ssh gets the right certificate for each host
# from the certssh agent with nothing but SSH_AUTH_SOCK set.
#
# The user CA starts out Ed25519 and signs the agent's P-384 keys, then moves to
# P-384 the way the README describes. The host CA is P-384.
#
# Requires: bao (or BAO_BIN), sshd, ssh, ssh-add, ssh-keygen, curl, jq, go.
# Runs unprivileged; sshd listens on high ports and logs in as the current user.
set -euo pipefail

BAO_BIN=${BAO_BIN:-bao}
SSHD_BIN=${SSHD_BIN:-$(command -v sshd || echo /usr/sbin/sshd)}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
PIDS=()

cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "${KEEP_WORK:-}" = "" ]; then rm -rf "$WORK"; else echo "work dir kept: $WORK"; fi
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  for f in "$WORK"/*.log; do echo "--- $f" >&2; tail -n 40 "$f" >&2; done
  exit 1
}

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

wait_http() {
  for _ in $(seq 1 100); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.1; done
  fail "timed out waiting for $1"
}

BAO_PORT=$(free_port)
export BAO_ADDR="http://127.0.0.1:$BAO_PORT"
export BAO_TOKEN=e2e-root
USER_NAME=$(id -un)

echo "== building certssh"
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/certssh" ./cmd/certssh)
certssh() { "$WORK/certssh" "$@"; }

# certssh keeps everything under HOME; give it a throwaway one (after the
# build, so Go's module cache stays where it was).
export HOME="$WORK/home"
unset XDG_CONFIG_HOME # it would move the configuration out of HOME
mkdir -p "$HOME"
SOCK="$HOME/.certssh/agent.sock"

echo "== starting OpenBao dev server"
"$BAO_BIN" server -dev -dev-root-token-id="$BAO_TOKEN" \
  -dev-listen-address="127.0.0.1:$BAO_PORT" >"$WORK/bao.log" 2>&1 &
PIDS+=($!)
wait_http "$BAO_ADDR/v1/sys/health"
bao() { "$BAO_BIN" "$@"; }

echo "== configuring user and host CAs"
create_ca() { # mount key_type
  bao secrets enable -path="$1" ssh >/dev/null
  bao write -field=public_key "$1/config/ca" generate_signing_key=true key_type="$2" >"$WORK/$1.pub"
}
create_ca ssh-client-signer ssh-ed25519
create_ca ssh-host-signer ecdsa-sha2-nistp384
write_role() { # allowed_user_key_lengths as JSON
  jq -n --argjson lengths "$1" '{key_type: "ca", allow_user_certificates: true, allowed_users: "env:infra,env:public",
    default_extensions: {"permit-pty": ""}, allowed_extensions: "permit-pty", ttl: "1h",
    key_id_format: "{{token_display_name}}", allowed_user_key_lengths: $lengths}' | bao write ssh-client-signer/roles/human - >/dev/null
}
write_role '{}'
bao write ssh-host-signer/roles/host key_type=ca allow_host_certificates=true \
  allowed_domains='*' allow_bare_domains=true allow_subdomains=true ttl=24h \
  allowed_extensions=certssh-principals@vexxhost.com >/dev/null
bao policy write ssh-infra - >/dev/null <<'EOF'
path "ssh-client-signer/sign/human" {
  capabilities        = ["create", "update"]
  required_parameters = ["valid_principals"]
  allowed_parameters  = { "valid_principals" = ["env:infra"], "*" = [] }
}
EOF
user_token() { bao token create -display-name=alice -policy=ssh-infra -ttl=1h -field=token; }
USER_TOKEN=$(user_token)

start_sshd() { # name principal [principals to list in the host certificate]
  local name=$1 principal=$2 listed=${3:-} port
  port=$(free_port)
  ssh-keygen -q -t ed25519 -N '' -f "$WORK/$name-host"
  jq -n --rawfile key "$WORK/$name-host.pub" --arg name "$name" --arg listed "$listed" \
    '{public_key: $key, cert_type: "host", valid_principals: $name}
     + (if $listed == "" then {} else {extensions: {"certssh-principals@vexxhost.com": $listed}} end)' \
    | bao write -field=signed_key ssh-host-signer/sign/host - >"$WORK/$name-host-cert.pub"
  echo "$principal" >"$WORK/$name-principals"
  cat >"$WORK/$name-sshd_config" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $WORK/$name-host
HostCertificate $WORK/$name-host-cert.pub
PidFile $WORK/$name-sshd.pid
TrustedUserCAKeys $WORK/ssh-client-signer.pub
AuthorizedPrincipalsFile $WORK/$name-principals
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
LogLevel VERBOSE
# The test opens 20 connections at once. All three values are needed: with
# just "100", random early drop still starts at the default of 10.
MaxStartups 100:30:100
EOF
  # OpenSSH 9.8+ penalises the readiness probe below (a connection without
  # authentication) and then refuses the parallel connections from 127.0.0.1.
  if "$SSHD_BIN" -t -f "$WORK/$name-sshd_config" -o PerSourcePenalties=no 2>/dev/null; then
    echo "PerSourcePenalties no" >>"$WORK/$name-sshd_config"
  fi
  "$SSHD_BIN" -D -e -f "$WORK/$name-sshd_config" >"$WORK/$name-sshd.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null && break; sleep 0.1; done
  echo "$port"
}

# infra-1's host certificate lists the principals it accepts, so it needs no
# profile; public-1 is found through the profile file.
echo "== starting sshd for infra-1 (env:infra, listed in its certificate) and public-1 (env:public)"
INFRA_PORT=$(start_sshd infra-1 env:infra env:infra)
PUBLIC_PORT=$(start_sshd public-1 env:public)

cat >"$WORK/profile.yaml" <<'EOF'
version: 1
profiles:
  - name: public
    principal: env:public
    hosts: [public-*]
EOF

echo "== starting the agent with no configuration"
certssh agent -upstream none -log-level debug >"$WORK/agent.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || fail "agent socket did not appear"

echo "== logging in (the agent picks the new context up)"
env -u BAO_TOKEN "$WORK/certssh" login -method token -token "$USER_TOKEN" -profiles "$WORK/profile.yaml" \
  -host-ca-patterns 'infra-*,public-*' "$BAO_ADDR" \
  >"$WORK/login.log" 2>&1 || fail "login failed"
grep -q "Logged in to 127.0.0.1 as token-alice" "$WORK/login.log" || fail "unexpected login output"
grep -q '^@cert-authority infra-\*,public-\* ecdsa-sha2-nistp384 .* certssh:127.0.0.1$' "$HOME/.ssh/known_hosts" \
  || fail "host CA not trusted in known_hosts"

# Plain ssh: only SSH_AUTH_SOCK points at certssh. Strict host key checking
# proves the host CA line works; no IdentityFile so only the agent is used.
plain_ssh() { # alias port
  SSH_AUTH_SOCK="$SOCK" ssh -F /dev/null -p "$2" -o IdentityFile=none \
    -o UserKnownHostsFile="$HOME/.ssh/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o StrictHostKeyChecking=yes -o HostKeyAlias="$1" -o BatchMode=yes \
    -o ConnectTimeout=5 -o LogLevel=ERROR "$USER_NAME@127.0.0.1" true
}
signs() { certssh status -json | jq -r .signs; }

echo "== ssh to infra-1 gets the env:infra certificate its host certificate asks for"
plain_ssh infra-1 "$INFRA_PORT" || fail "ssh to infra-1 failed"
last_login() { grep "Accepted publickey for $USER_NAME " "$WORK/infra-1-sshd.log" | tail -n 1; }
last_login | grep -q "ECDSA-CERT .*ID token-alice .*CA ED25519 " \
  || fail "infra-1 did not log a login with an ECDSA key signed by the Ed25519 CA"
SSH_AUTH_SOCK="$SOCK" ssh-add -L | ssh-keygen -L -f - >"$WORK/cert.txt"
grep -q 'env:infra' "$WORK/cert.txt" || fail "ssh-add -L does not show the certificate"
grep -q 'Type: ecdsa-sha2-nistp384-cert-v01@openssh.com user certificate' "$WORK/cert.txt" || fail "the key is not P-384"

echo "== ssh to public-1 is refused by policy, and the refusal is remembered"
plain_ssh public-1 "$PUBLIC_PORT" && fail "public-1 accepted a principal the policy forbids"
plain_ssh public-1 "$PUBLIC_PORT" && fail "public-1 accepted on retry"
certssh status -json | jq -e '.contexts[0].denied[0].principals == "env:public"' >/dev/null || fail "refusal not reported"
[ "$(signs)" = 2 ] || fail "expected 2 signing requests so far, got $(signs)"

echo "== 20 parallel connections reuse the certificate"
pids=()
for _ in $(seq 1 20); do plain_ssh infra-1 "$INFRA_PORT" & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || fail "a parallel ssh failed"; done
[ "$(signs)" = 2 ] || fail "parallel connections caused new signing requests: $(signs)"

certssh status >"$WORK/status.txt" || fail "status failed"
grep -q 'env:infra' "$WORK/status.txt" || fail "status does not list the certificate"

login_again() { # a new token, so a new key and certificate
  USER_TOKEN=$(user_token)
  env -u BAO_TOKEN "$WORK/certssh" login -method token -token "$USER_TOKEN" >"$WORK/login.log" 2>&1 || fail "login failed"
}

echo "== the user CA moves to P-384: trust both, switch, remove the old one"
OLD_ISSUER=$(bao read -field=default ssh-client-signer/config/issuers)
bao write -field=public_key ssh-client-signer/issuers/import/p384 \
  generate_signing_key=true key_type=ecdsa-sha2-nistp384 >>"$WORK/ssh-client-signer.pub"
login_again
plain_ssh infra-1 "$INFRA_PORT" || fail "ssh failed with both CAs trusted"
last_login | grep -q "CA ED25519 " || fail "the new CA was used before the switch"
bao write ssh-client-signer/config/issuers default=p384 >/dev/null
login_again
plain_ssh infra-1 "$INFRA_PORT" || fail "ssh failed after switching to the P-384 CA"
last_login | grep -q "ECDSA-CERT .*CA ECDSA " || fail "the certificate is not from the P-384 CA"
bao delete "ssh-client-signer/issuer/$OLD_ISSUER" >/dev/null
sed -i.old /^ssh-ed25519/d "$WORK/ssh-client-signer.pub"
login_again
plain_ssh infra-1 "$INFRA_PORT" || fail "ssh failed after removing the Ed25519 CA"

expect_signs() { # number of new signing requests since $before
  [ "$(signs)" = $((before + $1)) ] || fail "expected $1 signing requests, got $(($(signs) - before))"
}
context_status() { certssh status -json | jq -e ".contexts[0] | $1" >/dev/null; }

echo "== a role that allows only Ed25519 gets an Ed25519 key by default, with a warning"
write_role '{"ed25519": 0}'
login_again
before=$(signs)
plain_ssh infra-1 "$INFRA_PORT" || fail "no fallback to Ed25519"
last_login | grep -q "ED25519-CERT .*CA ECDSA " || fail "the fallback key is not Ed25519"
expect_signs 2
WARNING='context "127.0.0.1" uses an ed25519 key in memory because its signing role "human" refuses ecdsa-p384;'
certssh status | grep -q "^WARNING  *$WARNING.*\"ec\": 384.*certssh 1.0 removes this fallback" || fail "no warning in status"
grep -q 'level=WARN .*certssh 1.0 removes this fallback' "$WORK/agent.log" || fail "no warning in the log"
SSH_AUTH_SOCK="$SOCK" ssh-add -D 2>/dev/null # drops the certificate, as if it had expired
plain_ssh infra-1 "$INFRA_PORT" || fail "ssh failed the second time"
expect_signs 3 # P-384 was not asked for again

echo "== a refusal for another reason does not fall back"
login_again
before=$(signs)
plain_ssh public-1 "$PUBLIC_PORT" && fail "public-1 accepted a principal the policy forbids"
expect_signs 1
context_status '.key_type == "ecdsa-p384" and .key_warning == null' || fail "a policy refusal changed the key"

echo "== once the role allows P-384, it is used again without a new login"
plain_ssh infra-1 "$INFRA_PORT" || fail "no fallback to Ed25519"
write_role '{"ec": 384}'
SSH_AUTH_SOCK="$SOCK" ssh-add -D 2>/dev/null
plain_ssh infra-1 "$INFRA_PORT" || fail "ssh failed after the role changed"
last_login | grep -q "ECDSA-CERT .*CA ECDSA " || fail "the key is not P-384"
context_status '.key_type == "ecdsa-p384" and .key_warning == null' || fail "the warning is still there"

echo "== key_type: ecdsa-p384 is strict"
write_role '{"ed25519": 0}'
CONFIG=$HOME/.config/certssh/config.yaml
sed -i.old 's/^\( *\)address:.*/&\n\1key_type: ecdsa-p384/' "$CONFIG"
login_again
before=$(signs)
plain_ssh infra-1 "$INFRA_PORT" && fail "ssh worked although the role refuses P-384"
expect_signs 1
context_status '.key_type == "ecdsa-p384" and
  (.denied[0].reason | contains("agent.key_type") and contains("allowed_user_key_lengths"))' \
  || fail "status does not explain the refusal"

echo "== key_type_fallback: true turns the fallback back on"
sed -i.old 's/^\( *\)key_type:.*/&\n\1key_type_fallback: true/' "$CONFIG"
login_again
plain_ssh infra-1 "$INFRA_PORT" || fail "no fallback with key_type_fallback"

echo "== key_type: ed25519 needs no fallback"
sed -i.old '/key_type_fallback:/d; s/key_type: .*/key_type: ed25519/' "$CONFIG"
login_again
before=$(signs)
plain_ssh infra-1 "$INFRA_PORT" || fail "ssh with key_type ed25519 failed"
last_login | grep -q "ED25519-CERT .*CA ECDSA " || fail "the key is not Ed25519"
expect_signs 1
context_status '.key_warning == null' || fail "unexpected warning"

echo "== logout revokes the token and drops the certificate"
certssh logout >/dev/null || fail "logout failed"
bao token lookup "$USER_TOKEN" >/dev/null 2>&1 && fail "token still valid after logout"
plain_ssh infra-1 "$INFRA_PORT" && fail "ssh worked after logout"
SSH_AUTH_SOCK="$SOCK" ssh-add -L >/dev/null 2>&1 && fail "agent still holds a certificate after logout"

echo "PASS"
