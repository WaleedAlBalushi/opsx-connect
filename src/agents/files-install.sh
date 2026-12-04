#!/usr/bin/env bash
# OpsX server file reader installer (ADR-0015). Run as root on any Linux server, once; running it again is safe.
# It creates the unprivileged system user opsx-fsread, installs the read-only reader /usr/local/bin/opsx-fsread and its
# helper, writes the scope to /etc/opsx/fsread.conf, optionally sets up an SSH route (that user, forced command, no
# sudo), then checks the reader. It never gives the reader root: what it can read is what opsx-fsread may read.
# Replaced files are kept as *.bak-<time>.
#
#   sudo ./install.sh                                  # scope: the whole file system (/), hidden files shown
#   sudo ./install.sh --root /etc --root /opt --root /var/log   # only these trees
#   sudo ./install.sh --deny /srv/private              # also exclude a tree (/proc /sys /dev /run always are)
#   sudo ./install.sh --group adm --group splunk       # let the reader read what these groups may (e.g. /var/log)
#   sudo ./install.sh --no-hidden                      # don't list dot-files
#   sudo ./install.sh --ssh-key 'ssh-ed25519 AAAA... opsx-files'   # also the SSH route (skip for AWS SSM)
#   sudo ./install.sh --uninstall                      # remove the reader, settings and SSH key (the user is kept)
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

READER_DST=/usr/local/bin/opsx-fsread
HELPER_DST=/usr/local/lib/opsx/fsread.py
CONF=/etc/opsx/fsread.conf
USER_NAME=opsx-fsread
STAMP=$(date +%Y%m%d%H%M%S)
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTS=() DENY=() GROUPS_ADD=() HIDDEN=yes SSH_KEY="" UNINSTALL=0

die() { echo "OpsX setup stopped: $*" >&2; exit 1; }
say() { echo "  $*"; }
keep() { [ -e "$1" ] && cp -p "$1" "$1.bak-$STAMP" && say "kept the old $1 as $1.bak-$STAMP" || true; }
path_ok() { case "$1" in /*) ;; *) die "$2 must be an absolute path." ;; esac; case "$1" in *[!A-Za-z0-9_./@+-]*) die "$2 may only use letters, digits and _ . / @ + -" ;; esac; }

while [ $# -gt 0 ]; do
  case "$1" in
    --root) path_ok "${2:-}" "--root"; ROOTS+=("$2"); shift 2 ;;
    --deny) path_ok "${2:-}" "--deny"; DENY+=("$2"); shift 2 ;;
    --group) case "${2:-}" in ''|*[!a-z0-9_-]*) die "--group takes a group name" ;; esac; GROUPS_ADD+=("$2"); shift 2 ;;
    --no-hidden) HIDDEN=no; shift ;;
    --ssh-key) SSH_KEY="${2:-}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run it as root (sudo)."
[ "$(uname -s)" = Linux ] || die "the file reader works on Linux servers only."

if [ "$UNINSTALL" = 1 ]; then
  echo "Removing the OpsX file reader from $(uname -n)…"
  [ -e "$READER_DST" ] && rm -f "$READER_DST" && say "removed $READER_DST"
  [ -e "$HELPER_DST" ] && rm -f "$HELPER_DST" && say "removed $HELPER_DST"
  [ -e "$CONF" ] && mv "$CONF" "$CONF.bak-$STAMP" && say "moved $CONF to $CONF.bak-$STAMP"
  if id "$USER_NAME" >/dev/null 2>&1; then
    home=$(getent passwd "$USER_NAME" | cut -d: -f6)
    [ -e "$home/.ssh/authorized_keys" ] && mv "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys.bak-$STAMP" && say "disabled the SSH key of $USER_NAME"
    say "the user $USER_NAME is kept (locked); remove it with: userdel -r $USER_NAME"
  fi
  echo "Done. In OpsX, remove the set-up in Platforms › Server files › Access."
  exit 0
fi

for f in opsx-fsread fsread.py; do [ -r "$HERE/$f" ] || die "$f isn't next to this script. Use the command OpsX shows."; done
head -c 300 "$HERE/opsx-fsread" | grep -q 'OpsX server file reader' || die "$HERE/opsx-fsread isn't the OpsX reader."
PY=""
for p in /usr/bin/python3 /usr/libexec/platform-python /usr/local/bin/python3; do [ -x "$p" ] && { PY="$p"; break; }; done
[ -n "$PY" ] || die "python3 is needed (it reads the files and hides secrets); install it with the system package manager."
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' || die "python3 is older than 3.6."
for g in "${GROUPS_ADD[@]}"; do getent group "$g" >/dev/null || die "there is no group called $g."; done

echo "Setting up the OpsX file reader on $(uname -n)…"

# ---- The reader user: unprivileged, no password, never in sudoers ----------------------------------------------------
if ! id "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --create-home --shell /bin/sh "$USER_NAME"
  say "created the user $USER_NAME"
fi
passwd --lock "$USER_NAME" >/dev/null 2>&1 || true
for g in "${GROUPS_ADD[@]}"; do usermod -aG "$g" "$USER_NAME" && say "$USER_NAME may now read what group $g may read"; done
if id -nG "$USER_NAME" | tr ' ' '\n' | grep -qxE 'root|wheel|sudo|admin|docker|disk|shadow'; then
  die "$USER_NAME is in a privileged group ($(id -nG "$USER_NAME")); remove it from that group first."
fi

# ---- Files and scope ---------------------------------------------------------------------------------------------------
for pair in "opsx-fsread:$READER_DST:0755" "fsread.py:$HELPER_DST:0644"; do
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
join() { local IFS=:; echo "$*"; }
[ ${#ROOTS[@]} -gt 0 ] || ROOTS=(/)
install -d -o root -g root -m 0755 /etc/opsx
tmp=$(mktemp /etc/opsx/.fsread.conf.XXXXXX)
{
  echo "# Written by the OpsX installer on $(date -u +%Y-%m-%dT%H:%M:%SZ). What the OpsX file reader may look at."
  echo "# /proc /sys /dev /run are always excluded. Within the scope it reads only what $USER_NAME may read."
  echo "ROOTS=$(join "${ROOTS[@]}")"
  echo "DENY=$(join "${DENY[@]:-}")"
  echo "HIDDEN=$HIDDEN"
} > "$tmp"
if ! cmp -s <(grep -v '^#' "$tmp") <(grep -v '^#' "$CONF" 2>/dev/null); then
  keep "$CONF"
  chmod 0644 "$tmp" && chown root:root "$tmp" && mv -f "$tmp" "$CONF"
  say "wrote $CONF (scope: $(join "${ROOTS[@]}")${DENY[*]:+, excluding $(join "${DENY[@]}")})"
else
  rm -f "$tmp"
  say "$CONF already says this"
fi

# ---- SSH route (only with --ssh-key): the reader user itself, forced command, no sudo ---------------------------------
if [ -n "$SSH_KEY" ]; then
  case "$SSH_KEY" in ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-nistp256\ *) ;; *) die "--ssh-key must be one public key line (ssh-ed25519 …)." ;; esac
  case "$SSH_KEY" in *$'\n'*|*\"*) die "--ssh-key must be a single line without quotes." ;; esac
  home=$(getent passwd "$USER_NAME" | cut -d: -f6)
  install -d -o "$USER_NAME" -g "$(id -gn "$USER_NAME")" -m 0700 "$home/.ssh"
  line="command=\"$READER_DST\",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty $SSH_KEY"
  if [ "$(cat "$home/.ssh/authorized_keys" 2>/dev/null)" != "$line" ]; then
    keep "$home/.ssh/authorized_keys"
    printf '%s\n' "$line" > "$home/.ssh/authorized_keys"
    chown "$USER_NAME:$(id -gn "$USER_NAME")" "$home/.ssh/authorized_keys"
    chmod 0600 "$home/.ssh/authorized_keys"
    say "set the SSH key of $USER_NAME (it can only run the reader)"
  fi
fi

# ---- Check -------------------------------------------------------------------------------------------------------------
echo "Checking…"
out=$("$READER_DST" info e30 2>&1 || true)
case "$out" in OPSXFS1\ *) say "reader answers: ok (runs as $USER_NAME, read-only)" ;; *) die "the reader didn't answer as expected: $(echo "$out" | head -3 | tr '\n' ' ')" ;; esac
if "$READER_DST" 'rm -rf /' >/dev/null 2>&1; then die "the reader accepted a request it must refuse. Remove it (--uninstall) and report this."; fi
shadow=$("$PY" -c 'import base64,json; print(base64.urlsafe_b64encode(json.dumps({"path":"etc/shadow"}).encode()).decode().rstrip("="))')
if "$READER_DST" read "$shadow" >/dev/null 2>&1; then die "the reader read /etc/shadow; remove it (--uninstall) and report this."; fi
say "reader refuses anything else and never shows /etc/shadow: ok"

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
  echo "  2. Settings › Connections: an AWS SSM connection with document OpsX-FileRead; bind it to this server, Check access."
fi
echo "  3. Platforms › Server files › Access: pick this server, that connection and who may view. Then Check reader."
