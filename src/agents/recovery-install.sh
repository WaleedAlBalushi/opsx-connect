#!/usr/bin/env bash
# OpsX recovery agent installer (ADR-0016). Run as root on a Linux server, once; running it again is safe.
# It installs the agent /usr/local/bin/opsx-recover and its helper, writes /etc/opsx/recovery.conf (what may ever be
# exported), creates /var/lib/opsx-recover (mode 700), optionally sets up an SSH route (user opsx-recover, forced
# command, sudo for exactly the agent), then checks the agent. Backups run only plans signed with OpsX's key
# (--signing-key) and go with Restic (encrypted) only to the S3 bucket named with --store s3:<bucket>. Replaced files are
# kept as *.bak-<time>.
#
#   sudo ./install.sh                                   # scope: the whole file system (/)
#   sudo ./install.sh --root /opt --root /etc --root /var/lib    # only these trees may ever be exported
#   sudo ./install.sh --deny /srv/private               # never export this tree (/proc /sys /dev /run never are)
#   sudo ./install.sh --ssh-key 'ssh-ed25519 AAAA... opsx-recover'   # also the SSH route (skip for AWS SSM)
#   sudo ./install.sh --signing-key <base64 SPKI>   # OpsX's public signing key: enables backups
#   sudo ./install.sh --store s3:my-backup-bucket        # the S3 bucket backups may go to
#   sudo ./install.sh --no-tools                      # don't install openssl from the system repositories
#   sudo ./install.sh --uninstall                       # remove the agent, its settings and SSH access (state kept)
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

AGENT_DST=/usr/local/bin/opsx-recover
HELPER_DST=/usr/local/lib/opsx/recover.py
OLD_README=/usr/local/lib/opsx/README-RESTORE.md  # from agents before 0.4.1 (package restores were retired)
CONF=/etc/opsx/recovery.conf
STATE=/var/lib/opsx-recover
SUDOERS=/etc/sudoers.d/opsx-recover
USER_NAME=opsx-recover
STAMP=$(date +%Y%m%d%H%M%S)
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTS=() DENY=() STORES=() SSH_KEY="" SIGNING_KEY="" UNINSTALL=0 TOOLS=1

die() { echo "OpsX setup stopped: $*" >&2; exit 1; }
say() { echo "  $*"; }
keep() { [ -e "$1" ] && cp -p "$1" "$1.bak-$STAMP" && say "kept the old $1 as $1.bak-$STAMP" || true; }
path_ok() { case "$1" in /*) ;; *) die "$2 must be an absolute path." ;; esac; case "$1" in *[!A-Za-z0-9_./@+-]*) die "$2 may only use letters, digits and _ . / @ + -" ;; esac; }

while [ $# -gt 0 ]; do
  case "$1" in
    --root) path_ok "${2:-}" "--root"; ROOTS+=("$2"); shift 2 ;;
    --deny) path_ok "${2:-}" "--deny"; DENY+=("$2"); shift 2 ;;
    --ssh-key) SSH_KEY="${2:-}"; shift 2 ;;
    --signing-key) SIGNING_KEY="${2:-}"; case "$SIGNING_KEY" in *[!A-Za-z0-9+/=]*|"") die "--signing-key must be base64 (OpsX shows it)" ;; esac; shift 2 ;;
    --store) case "${2:-}" in s3:[a-z0-9]*) ;; folder:/*|https://*|http://*) say "skipped --store $2: package stores were retired; backups go to S3"; shift 2; continue ;; *) die "--store is s3:<bucket>" ;; esac
             case "${2:-}" in *,*|*" "*|*\"*|*\'*|*\$*|*\`*) die "--store has characters that aren't allowed" ;; esac; STORES+=("$2"); shift 2 ;;
    --no-tools) TOOLS=0; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run it as root (sudo)."
[ "$(uname -s)" = Linux ] || die "the recovery agent works on Linux servers only."

if [ "$UNINSTALL" = 1 ]; then
  echo "Removing the OpsX recovery agent from $(uname -n)…"
  [ -e "$AGENT_DST" ] && rm -f "$AGENT_DST" && say "removed $AGENT_DST"
  [ -e "$HELPER_DST" ] && rm -f "$HELPER_DST" && say "removed $HELPER_DST"
  rm -f "$OLD_README"
  [ -e "$CONF" ] && mv "$CONF" "$CONF.bak-$STAMP" && say "moved $CONF to $CONF.bak-$STAMP"
  [ -e "$SUDOERS" ] && rm -f "$SUDOERS" && say "removed $SUDOERS"
  if id "$USER_NAME" >/dev/null 2>&1; then
    home=$(getent passwd "$USER_NAME" | cut -d: -f6)
    [ -e "$home/.ssh/authorized_keys" ] && mv "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys.bak-$STAMP" && say "disabled the SSH key of $USER_NAME"
    say "the user $USER_NAME is kept (locked); remove it with: userdel -r $USER_NAME"
  fi
  say "$STATE is kept (it holds the last inventory); remove it with: rm -r $STATE"
  echo "Done. In OpsX, remove the agent in Infrastructure › Recovery › the server › Set-up."
  exit 0
fi

for f in opsx-recover recover.py; do [ -r "$HERE/$f" ] || die "$f isn't next to this script. Use the command OpsX shows."; done
head -c 300 "$HERE/opsx-recover" | grep -q 'OpsX recovery agent' || die "$HERE/opsx-recover isn't the OpsX recovery agent."
PY=""
for p in /usr/bin/python3 /usr/libexec/platform-python /usr/local/bin/python3; do [ -x "$p" ] && { PY="$p"; break; }; done
[ -n "$PY" ] || die "python3 is needed; install it with the system package manager."
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' || die "python3 is older than 3.6."

echo "Setting up the OpsX recovery agent on $(uname -n)…"

# ---- Files, scope and state ----------------------------------------------------------------------------------------
for pair in "opsx-recover:$AGENT_DST:0755" "recover.py:$HELPER_DST:0644"; do
  src="$HERE/${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
  install -d -o root -g root -m 0755 "$(dirname "$dst")"
  if ! cmp -s "$src" "$dst" 2>/dev/null; then
    keep "$dst"
    install -o root -g root -m "$mode" "$src" "$dst.new" && mv -f "$dst.new" "$dst"
    say "installed $dst"
  else
    say "$dst is already this version"
  fi
done
install -d -o root -g root -m 0700 "$STATE"
[ -e "$OLD_README" ] && rm -f "$OLD_README" && say "removed $OLD_README (package restores were retired)"
# Kept from the current settings when not given again (an update must not switch exports off).
old() { grep -E "^$1=" "$CONF" 2>/dev/null | tail -1 | cut -d= -f2- || true; }
[ -n "$SIGNING_KEY" ] || SIGNING_KEY=$(old SIGNING_KEY)
STORES_LINE=$(IFS=,; echo "${STORES[*]:-}")
# Kept when not given again: only its S3 buckets (package stores were retired).
[ -n "$STORES_LINE" ] || STORES_LINE=$(old STORES | tr ',' '\n' | grep '^s3:' | paste -sd, - || true)
S3_ENDPOINT=$(old S3_ENDPOINT)
join() { local IFS=:; echo "$*"; }
[ ${#ROOTS[@]} -gt 0 ] || ROOTS=(/)
install -d -o root -g root -m 0755 /etc/opsx
tmp=$(mktemp /etc/opsx/.recovery.conf.XXXXXX)
{
  echo "# Written by the OpsX installer on $(date -u +%Y-%m-%dT%H:%M:%SZ). What the OpsX recovery agent may ever export."
  echo "# These settings win over anything OpsX asks. /proc /sys /dev /run are always excluded."
  echo "ROOTS=$(join "${ROOTS[@]}")"
  echo "DENY=$(join "${DENY[@]:-}")"
  echo "SIGNING_KEY=$SIGNING_KEY"
  echo "STORES=$STORES_LINE"
  [ -z "$S3_ENDPOINT" ] || echo "S3_ENDPOINT=$S3_ENDPOINT"
} > "$tmp"
if ! cmp -s <(grep -v '^#' "$tmp") <(grep -v '^#' "$CONF" 2>/dev/null); then
  keep "$CONF"
  chmod 0644 "$tmp" && chown root:root "$tmp" && mv -f "$tmp" "$CONF"
  say "wrote $CONF (scope: $(join "${ROOTS[@]}")${DENY[*]:+, never $(join "${DENY[@]}")})"
else
  rm -f "$tmp"
  say "$CONF already says this"
fi

# ---- SSH route (only with --ssh-key): user opsx-recover, forced command, sudo for exactly the agent -------------------
if [ -n "$SSH_KEY" ]; then
  case "$SSH_KEY" in ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-nistp256\ *) ;; *) die "--ssh-key must be one public key line (ssh-ed25519 …)." ;; esac
  case "$SSH_KEY" in *$'\n'*|*\"*) die "--ssh-key must be a single line without quotes." ;; esac
  command -v sudo >/dev/null || die "the SSH route needs sudo (or use AWS SSM)."
  if ! id "$USER_NAME" >/dev/null 2>&1; then
    useradd --system --create-home --shell /bin/sh "$USER_NAME"
    say "created the user $USER_NAME"
  fi
  passwd --lock "$USER_NAME" >/dev/null 2>&1 || true
  tmp=$(mktemp)
  printf '# OpsX recovery agent (ADR-0016): %s may run exactly the agent as root, nothing else.\n%s ALL=(root) NOPASSWD: %s\n' "$USER_NAME" "$USER_NAME" "$AGENT_DST" > "$tmp"
  visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "the sudoers rule didn't pass visudo -c."; }
  install -o root -g root -m 0440 "$tmp" "$SUDOERS" && rm -f "$tmp"
  say "wrote $SUDOERS ($USER_NAME may run only $AGENT_DST)"
  home=$(getent passwd "$USER_NAME" | cut -d: -f6)
  install -d -o "$USER_NAME" -g "$(id -gn "$USER_NAME")" -m 0700 "$home/.ssh"
  line="command=\"$AGENT_DST\",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty $SSH_KEY"
  if [ "$(cat "$home/.ssh/authorized_keys" 2>/dev/null)" != "$line" ]; then
    keep "$home/.ssh/authorized_keys"
    printf '%s\n' "$line" > "$home/.ssh/authorized_keys"
    chown "$USER_NAME:$(id -gn "$USER_NAME")" "$home/.ssh/authorized_keys"
    chmod 0600 "$home/.ssh/authorized_keys"
    say "set the SSH key of $USER_NAME (it can only run the agent)"
  fi
fi

# ---- Check -------------------------------------------------------------------------------------------------------------
echo "Checking…"
out=$("$AGENT_DST" info e30 2>&1 || true)
case "$out" in OPSXRC1\ *) say "agent answers: ok" ;; *) die "the agent didn't answer as expected: $(echo "$out" | head -3 | tr '\n' ' ')" ;; esac
if "$AGENT_DST" 'rm -rf /' >/dev/null 2>&1; then die "the agent accepted a request it must refuse. Remove it (--uninstall) and report this."; fi
if "$AGENT_DST" start e30 >/dev/null 2>&1; then die "the agent accepted a backup without a signed plan. Remove it (--uninstall) and report this."; fi
say "agent refuses anything else: ok"
for t in openssl; do
  command -v "$t" >/dev/null && continue
  if [ "$TOOLS" = 1 ]; then
    if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$t" >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null; then dnf install -y -q "$t" >/dev/null 2>&1 || true; fi
  fi
  command -v "$t" >/dev/null && say "installed $t from the system repositories" || say "note: $t isn't installed; backups need it (apt/dnf install $t)"
done
[ -n "$SIGNING_KEY" ] && say "backups: enabled (plans must be signed by OpsX)" || say "backups: off until the installer gets --signing-key (OpsX shows the command)"

iid=""
if t=$(curl -fsS -m 1 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null); then
  iid=$(curl -fsS -m 1 -H "X-aws-ec2-metadata-token: $t" http://169.254.169.254/latest/meta-data/instance-id 2>/dev/null || true)
fi
echo
echo "Done. Nothing else on this server was changed."
echo "Next, in OpsX:"
echo "  1. Automation › Access › Servers & access: this server must be registered (${iid:+EC2 instance id $iid, }address $( (hostname -I 2>/dev/null || true) | awk '{print $1}'))."
if [ -n "$SSH_KEY" ]; then
  echo "  2. Settings › Connections: an SSH connection for user $USER_NAME (the matching private key); bind it to this server, Check access."
else
  echo "  2. Settings › Connections: an AWS SSM connection with document OpsX-RecoveryExport; bind it to this server, Check access."
fi
echo "  3. Infrastructure › Recovery › this server › Set-up: pick that connection and who may view. Then Discover."
