#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

readonly INSTALL_DIR=/usr/local/bin
readonly CONFIG_DIR=/etc/infrapilot
readonly STATE_DIR=/var/lib/infrapilot
readonly UNIT_FILE=/etc/systemd/system/infrapilot-agent.service
readonly HELPER_UNIT_FILE=/etc/systemd/system/infrapilot-privileged.service
readonly SOCKET_UNIT_FILE=/etc/systemd/system/infrapilot-privileged.socket
readonly DEFAULT_RELEASE_BASE_URL=https://github.com/infrapilot/infrapilot/releases/download

usage() {
  cat <<'EOF'
Usage:
  install-agent.sh --version VERSION --server-url URL --server-name NAME \
    --server-ca-file PATH [--re-enroll] [--release-base-url URL] \
    [--signature-public-key PATH] \
    [--agent-binary-file PATH --agent-binary-sha256 SHA256]

One-time tokens are read without echo from the terminal, or provided through
INFRAPILOT_REGISTRATION_TOKEN / INFRAPILOT_REENROLLMENT_TOKEN.
Use --agent-binary-file and --agent-binary-sha256 to install a locally built
Agent instead of downloading a release.
EOF
}

fail() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

version=
server_url=
server_name=
server_ca_file=
release_base_url="${INFRAPILOT_RELEASE_BASE_URL:-$DEFAULT_RELEASE_BASE_URL}"
signature_public_key=
agent_binary_file=
agent_binary_sha256=
reenroll=false

while (($#)); do
  case "$1" in
    --version)
      (($# >= 2)) || fail "--version requires a value"
      version=$2
      shift 2
      ;;
    --server-url)
      (($# >= 2)) || fail "--server-url requires a value"
      server_url=$2
      shift 2
      ;;
    --server-name)
      (($# >= 2)) || fail "--server-name requires a value"
      server_name=$2
      shift 2
      ;;
    --server-ca-file)
      (($# >= 2)) || fail "--server-ca-file requires a value"
      server_ca_file=$2
      shift 2
      ;;
    --release-base-url)
      (($# >= 2)) || fail "--release-base-url requires a value"
      release_base_url=$2
      shift 2
      ;;
    --signature-public-key)
      (($# >= 2)) || fail "--signature-public-key requires a value"
      signature_public_key=$2
      shift 2
      ;;
    --agent-binary-file)
      (($# >= 2)) || fail "--agent-binary-file requires a value"
      agent_binary_file=$2
      shift 2
      ;;
    --agent-binary-sha256)
      (($# >= 2)) || fail "--agent-binary-sha256 requires a value"
      agent_binary_sha256=$2
      shift 2
      ;;
    --re-enroll)
      reenroll=true
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      fail "unknown argument: $1"
      ;;
  esac
done

[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] ||
  fail "--version must be a version tag such as v1.2.3"
[[ "$server_url" =~ ^https://(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9][A-Za-z0-9.-]*)(:[0-9]{1,5})?$ ]] ||
  fail "--server-url must be an HTTPS origin without a path, query, or credentials"
[[ "$server_name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,149}$ ]] ||
  fail "--server-name must be 1-150 safe ASCII characters"
[[ "$release_base_url" =~ ^https://[^[:space:]?#]+$ ]] ||
  fail "--release-base-url must use HTTPS and cannot include a query or fragment"
[[ "$release_base_url" != *@* ]] || fail "--release-base-url cannot contain credentials"
if [[ -n "$agent_binary_file" || -n "$agent_binary_sha256" ]]; then
  [[ -n "$agent_binary_file" && -n "$agent_binary_sha256" ]] ||
    fail "--agent-binary-file and --agent-binary-sha256 must be provided together"
  [[ -f "$agent_binary_file" && -r "$agent_binary_file" && ! -L "$agent_binary_file" ]] ||
    fail "local Agent binary must be a readable, regular file and not a symbolic link"
  [[ "$agent_binary_sha256" =~ ^[[:xdigit:]]{64}$ ]] ||
    fail "--agent-binary-sha256 must be a 64-character SHA-256 hex value"
  [[ -z "$signature_public_key" ]] ||
    fail "--signature-public-key cannot be used with a local Agent binary"
fi
[[ -r "$server_ca_file" ]] || fail "cannot read Control Plane CA file: $server_ca_file"
if [[ "$reenroll" == true ]]; then
  [[ -f "$credential_bundle" || (-f "$certificate_file" && -f "$private_key_file") ]] ||
    fail "--re-enroll requires an existing Agent identity"
fi

if [[ "$server_url" =~ :([0-9]+)$ ]]; then
  port=${BASH_REMATCH[1]}
  ((10#$port >= 1 && 10#$port <= 65535)) || fail "--server-url has an invalid port"
fi

[[ "$(uname -s)" == Linux ]] || fail "only Linux with systemd is supported"
case "$(uname -m)" in
  x86_64|amd64) architecture=amd64 ;;
  aarch64|arm64) architecture=arm64 ;;
  *) fail "unsupported CPU architecture: $(uname -m); supported architectures are amd64 and arm64" ;;
esac
command -v systemctl >/dev/null 2>&1 || fail "systemctl is required"
[[ -d /run/systemd/system ]] || fail "systemd must be running to install the service"
((EUID == 0)) || fail "run this installer as root (for example with sudo)"

for command_name in curl sha256sum awk openssl install mktemp getconf getent groupadd useradd runuser id chown chmod; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command not found: $command_name"
done
[[ "$(getconf LONG_BIT)" == 64 ]] || fail "a 64-bit Linux userspace is required"
if [[ -n "$signature_public_key" ]]; then
  [[ -r "$signature_public_key" ]] || fail "cannot read signature public key: $signature_public_key"
fi
openssl x509 -in "$server_ca_file" -noout >/dev/null 2>&1 ||
  fail "Control Plane CA file is not a valid PEM certificate"

[[ ! -L "$STATE_DIR" ]] || fail "Agent state directory must not be a symbolic link"
[[ ! -L "$CONFIG_DIR" ]] || fail "Agent configuration directory must not be a symbolic link"
certificate_file="$STATE_DIR/agent.crt"
private_key_file="$STATE_DIR/agent.key"
credential_bundle="$certificate_file.bundle"

release_base_url=${release_base_url%/}
asset="infrapilot-agent-linux-$architecture"
release_url="$release_base_url/$version"
work_dir=$(mktemp -d)
config_tmp=
unit_tmp=
helper_unit_tmp=
socket_unit_tmp=
binary_tmp=
cleanup() {
  [[ -z "$config_tmp" ]] || rm -f -- "$config_tmp"
  [[ -z "$unit_tmp" ]] || rm -f -- "$unit_tmp"
  [[ -z "$helper_unit_tmp" ]] || rm -f -- "$helper_unit_tmp"
  [[ -z "$socket_unit_tmp" ]] || rm -f -- "$socket_unit_tmp"
  [[ -z "$binary_tmp" ]] || rm -f -- "$binary_tmp"
  [[ -z "$work_dir" ]] || rm -rf -- "$work_dir"
}
trap cleanup EXIT

download() {
  local url=$1
  local destination=$2
  curl --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 \
    --connect-timeout 15 --max-time 180 --max-filesize 104857600 \
    --output "$destination" "$url"
}

if [[ -n "$agent_binary_file" ]]; then
  install -o root -g root -m 0600 "$agent_binary_file" "$work_dir/$asset" ||
    fail "could not copy the local Agent binary"
  printf '%s  %s\n' "$agent_binary_sha256" "$work_dir/$asset" |
    sha256sum --check --status || fail "local Agent binary SHA-256 verification failed"
else
  download "$release_url/$asset" "$work_dir/$asset" ||
    fail "could not download Agent release $version for linux/$architecture"
  download "$release_url/SHA256SUMS" "$work_dir/SHA256SUMS" ||
    fail "could not download the release checksum manifest"

  if [[ -n "$signature_public_key" ]]; then
    download "$release_url/SHA256SUMS.sig" "$work_dir/SHA256SUMS.sig" ||
      fail "could not download the signed checksum manifest"
    openssl dgst -sha256 -verify "$signature_public_key" \
      -signature "$work_dir/SHA256SUMS.sig" "$work_dir/SHA256SUMS" >/dev/null ||
      fail "release checksum signature verification failed"
  fi

  checksum_count=$(awk -v asset="$asset" '$2 == asset { count++ } END { print count + 0 }' "$work_dir/SHA256SUMS")
  [[ "$checksum_count" == 1 ]] || fail "checksum manifest must contain exactly one entry for $asset"
  expected_checksum=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$work_dir/SHA256SUMS")
  [[ "$expected_checksum" =~ ^[[:xdigit:]]{64}$ ]] || fail "release checksum is malformed"
  printf '%s  %s\n' "$expected_checksum" "$work_dir/$asset" |
    sha256sum --check --status || fail "Agent binary checksum verification failed"
fi

openssl x509 -in "$server_ca_file" -outform PEM -out "$work_dir/control-plane-ca.crt"
if [[ -e "$certificate_file" || -L "$certificate_file" || -e "$private_key_file" || -L "$private_key_file" ||
      -e "$credential_bundle" || -L "$credential_bundle" ]]; then
  [[ ! -L "$certificate_file" && ! -L "$private_key_file" && ! -L "$credential_bundle" ]] ||
    fail "Agent identity files must not be symbolic links"
  [[ -f "$credential_bundle" || (-f "$certificate_file" && -f "$private_key_file") ]] ||
    fail "Agent identity is incomplete; preserve the existing state and repair it before reinstalling"
  [[ ! -L "$CONFIG_DIR/control-plane-ca.crt" && -f "$CONFIG_DIR/control-plane-ca.crt" ]] ||
    fail "existing Agent identity has no safe installed Control Plane CA; operator action is required"
  cmp -s "$work_dir/control-plane-ca.crt" "$CONFIG_DIR/control-plane-ca.crt" ||
    fail "provided Control Plane CA differs from the installed identity's CA"
fi

if ! getent group infrapilot >/dev/null; then
  groupadd --system infrapilot
fi
if ! getent passwd infrapilot >/dev/null; then
  nologin=$(command -v nologin) || fail "nologin is required to create the Agent service account"
  useradd --system --gid infrapilot --home-dir "$STATE_DIR" --no-create-home --shell "$nologin" infrapilot
fi
agent_gid=$(getent group infrapilot | awk -F: '{ print $3 }')
[[ -n "$agent_gid" ]] || fail "could not resolve the infrapilot group"
[[ "$(id -u infrapilot)" != 0 ]] || fail "the infrapilot account must not have UID 0"
[[ "$(id -gn infrapilot)" == infrapilot ]] || fail "the infrapilot account must use its dedicated primary group"
[[ "$(id -Gn infrapilot)" == infrapilot ]] || fail "the infrapilot account must not have supplementary groups"
agent_shell=$(getent passwd infrapilot | awk -F: '{ print $7 }')
[[ "$agent_shell" == */nologin || "$agent_shell" == */false ]] ||
  fail "the infrapilot account must use a non-login shell"
group_members=$(getent group infrapilot | awk -F: '{ print $4 }')
[[ -z "$group_members" || "$group_members" == infrapilot ]] ||
  fail "the infrapilot group must not contain unrelated users"
other_group_users=$(getent passwd | awk -F: -v gid="$agent_gid" '$4 == gid && $1 != "infrapilot" { print $1 }')
[[ -z "$other_group_users" ]] || fail "the infrapilot group is a primary group for unrelated users"

install -d -o root -g root -m 0755 "$INSTALL_DIR"

for service in infrapilot-agent.service infrapilot-privileged.service; do
  if systemctl is-active --quiet "$service"; then
    systemctl stop "$service"
  fi
done
[[ ! -L "$STATE_DIR" ]] || fail "Agent state directory must not be a symbolic link"
if [[ -e "$STATE_DIR" ]]; then
  [[ -d "$STATE_DIR" ]] || fail "Agent state path exists and is not a directory"
  chown root:root "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
fi
[[ ! -L "$certificate_file" && ! -L "$private_key_file" && ! -L "$credential_bundle" ]] ||
  fail "Agent identity files must not be symbolic links"
agent_binary="$INSTALL_DIR/infrapilot-agent"
binary_tmp=$(mktemp "$INSTALL_DIR/.infrapilot-agent.XXXXXX")
install -o root -g root -m 0755 "$work_dir/$asset" "$binary_tmp"
mv -f -- "$binary_tmp" "$agent_binary"
binary_tmp=

install -d -o root -g infrapilot -m 0750 "$CONFIG_DIR"
install -d -o root -g root -m 0700 "$STATE_DIR"
[[ ! -L "$CONFIG_DIR/control-plane-ca.crt" ]] ||
  fail "installed Control Plane CA must not be a symbolic link"
if [[ -e "$certificate_file" || -L "$certificate_file" || -e "$private_key_file" || -L "$private_key_file" ||
      -e "$credential_bundle" || -L "$credential_bundle" ]]; then
  [[ -f "$credential_bundle" || (-f "$certificate_file" && -f "$private_key_file") ]] ||
    fail "Agent identity is incomplete; preserve the existing state and repair it before reinstalling"
  [[ -f "$CONFIG_DIR/control-plane-ca.crt" ]] ||
    fail "existing Agent identity has no installed Control Plane CA; re-enrollment requires operator action"
  cmp -s "$work_dir/control-plane-ca.crt" "$CONFIG_DIR/control-plane-ca.crt" ||
    fail "provided Control Plane CA differs from the installed identity's CA"
  for identity_file in "$certificate_file" "$private_key_file" "$credential_bundle"; do
    if [[ -f "$identity_file" ]]; then
      chown infrapilot:infrapilot "$identity_file"
      if [[ "$identity_file" == "$private_key_file" || "$identity_file" == "$credential_bundle" ]]; then
        chmod 0600 "$identity_file"
      else
        chmod 0644 "$identity_file"
      fi
    fi
  done
else
  install -o root -g root -m 0644 "$work_dir/control-plane-ca.crt" "$CONFIG_DIR/control-plane-ca.crt"
fi
chown root:root "$CONFIG_DIR/control-plane-ca.crt"
chmod 0644 "$CONFIG_DIR/control-plane-ca.crt"
chown infrapilot:infrapilot "$STATE_DIR"
chmod 0700 "$STATE_DIR"

config_tmp=$(mktemp "$CONFIG_DIR/.agent.yaml.XXXXXX")
cat >"$config_tmp" <<EOF
server_url: "$server_url"
server_ca_file: "$CONFIG_DIR/control-plane-ca.crt"
registration_token: ""
server_name: "$server_name"
certificate_file: "$certificate_file"
private_key_file: "$private_key_file"
root_path: /
heartbeat_interval: 15s
metrics_interval: 15s
poll_interval: 3s
EOF
chown root:infrapilot "$config_tmp"
chmod 0640 "$config_tmp"
mv -f -- "$config_tmp" "$CONFIG_DIR/agent.yaml"
config_tmp=

if [[ "$reenroll" == true ]]; then
  reenrollment_token=${INFRAPILOT_REENROLLMENT_TOKEN:-}
  if [[ -z "$reenrollment_token" ]]; then
    [[ -r /dev/tty ]] || fail "set INFRAPILOT_REENROLLMENT_TOKEN for non-interactive re-enrollment"
    IFS= read -r -s -p "One-time Agent re-enrollment token: " reenrollment_token </dev/tty
    printf '\n' >/dev/tty
  fi
  [[ -n "$reenrollment_token" ]] || fail "re-enrollment token cannot be empty"
  INFRAPILOT_REENROLLMENT_TOKEN="$reenrollment_token" \
    runuser --whitelist-environment=INFRAPILOT_REENROLLMENT_TOKEN -u infrapilot -- \
      "$agent_binary" -config "$CONFIG_DIR/agent.yaml" -register-only ||
    fail "Agent re-enrollment failed; check the Control Plane URL, CA, token, and server logs"
  unset reenrollment_token INFRAPILOT_REENROLLMENT_TOKEN
elif [[ ! -f "$credential_bundle" && ! -f "$certificate_file" ]]; then
  registration_token=${INFRAPILOT_REGISTRATION_TOKEN:-}
  if [[ -z "$registration_token" ]]; then
    [[ -r /dev/tty ]] || fail "set INFRAPILOT_REGISTRATION_TOKEN for non-interactive registration"
    IFS= read -r -s -p "One-time Agent registration token: " registration_token </dev/tty
    printf '\n' >/dev/tty
  fi
  [[ -n "$registration_token" ]] || fail "registration token cannot be empty"
  INFRAPILOT_REGISTRATION_TOKEN="$registration_token" \
    runuser --whitelist-environment=INFRAPILOT_REGISTRATION_TOKEN -u infrapilot -- \
      "$agent_binary" -config "$CONFIG_DIR/agent.yaml" -register-only ||
    fail "Agent registration failed; check the Control Plane URL, CA, token, and server logs"
  unset registration_token INFRAPILOT_REGISTRATION_TOKEN
else
  runuser -u infrapilot -- "$agent_binary" -config "$CONFIG_DIR/agent.yaml" -register-only ||
    fail "existing Agent identity could not be validated against this Control Plane"
fi

helper_unit_tmp=$(mktemp /etc/systemd/system/.infrapilot-privileged.service.XXXXXX)
cat >"$helper_unit_tmp" <<'EOF'
[Unit]
Description=InfraPilot Privileged Helper
Requires=infrapilot-privileged.socket
After=infrapilot-privileged.socket docker.service

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/bin/infrapilot-agent -privileged-helper
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/run
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=true
RestrictSUIDSGID=true
EOF
chown root:root "$helper_unit_tmp"
chmod 0644 "$helper_unit_tmp"
mv -f -- "$helper_unit_tmp" "$HELPER_UNIT_FILE"
helper_unit_tmp=

socket_unit_tmp=$(mktemp /etc/systemd/system/.infrapilot-privileged.socket.XXXXXX)
cat >"$socket_unit_tmp" <<'EOF'
[Unit]
Description=InfraPilot Privileged Helper Socket

[Socket]
ListenStream=/run/infrapilot/privileged.sock
SocketUser=root
SocketGroup=infrapilot
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=true
Service=infrapilot-privileged.service

[Install]
WantedBy=sockets.target
EOF
chown root:root "$socket_unit_tmp"
chmod 0644 "$socket_unit_tmp"
mv -f -- "$socket_unit_tmp" "$SOCKET_UNIT_FILE"
socket_unit_tmp=

unit_tmp=$(mktemp /etc/systemd/system/.infrapilot-agent.service.XXXXXX)
cat >"$unit_tmp" <<'EOF'
[Unit]
Description=InfraPilot Server Agent
Wants=network-online.target
Requires=infrapilot-privileged.socket
After=network-online.target infrapilot-privileged.socket

[Service]
Type=simple
User=infrapilot
Group=infrapilot
UMask=0077
ExecStart=/usr/local/bin/infrapilot-agent -config /etc/infrapilot/agent.yaml
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/infrapilot
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LimitNOFILE=8192

[Install]
WantedBy=multi-user.target
EOF
chown root:root "$unit_tmp"
chmod 0644 "$unit_tmp"
mv -f -- "$unit_tmp" "$UNIT_FILE"
unit_tmp=

systemctl daemon-reload
systemctl enable infrapilot-privileged.socket
systemctl enable infrapilot-agent.service
systemctl restart infrapilot-privileged.socket
systemctl restart infrapilot-privileged.service
systemctl restart infrapilot-agent.service
service_active=false
for ((attempt = 0; attempt < 15; attempt++)); do
  if systemctl is-active --quiet infrapilot-privileged.service &&
      systemctl is-active --quiet infrapilot-privileged.socket &&
      systemctl is-active --quiet infrapilot-agent.service; then
    service_active=true
    break
  fi
  sleep 2
done
if [[ "$service_active" != true ]]; then
  systemctl status --no-pager --full infrapilot-agent.service >&2 || true
  systemctl status --no-pager --full infrapilot-privileged.service >&2 || true
  fail "Agent service did not become active"
fi

printf 'InfraPilot Agent %s installed for linux/%s and registered as %s.\n' \
  "$version" "$architecture" "$server_name"
printf 'Service status: systemctl status infrapilot-agent.service infrapilot-privileged.service\n'
