#!/usr/bin/env bash
# OpsX Splunk control installer (ADR-0011). Run as root on the Splunk server, once; running it again is safe.
# It installs the fixed wrapper /usr/local/bin/opsx-splunkctl, writes /etc/opsx/splunkctl.conf (how Splunk runs here,
# detected or given), optionally sets up the SSH route (dedicated user, forced command, one sudoers line), then checks
# the wrapper. It never starts, stops or restarts Splunk: the only Splunk command it runs is the wrapper's read-only
# "status". Existing files it replaces are kept as *.bak-<time>.
#
#   sudo ./install.sh                          # detect Docker / systemd / Splunk CLI
#   sudo ./install.sh --mode docker --container splunk
#   sudo ./install.sh --mode systemd --unit Splunkd --splunk-home /opt/splunk
#   sudo ./install.sh --mode cli --splunk-home /opt/splunk --splunk-user splunk
#   sudo ./install.sh --ssh-key 'ssh-ed25519 AAAA... opsx'   # also set up the SSH route (skip for AWS SSM)
#   sudo ./install.sh --config                 # also install the read-only configuration reader (ADR-0014)
#   sudo ./install.sh --config --config-ssh-key 'ssh-ed25519 AAAA... opsx-conf'  # and its own SSH route
#   sudo ./install.sh --config --config-ssh-key 'ssh-ed25519 …' --config-forward 8089  # OpsX reads Splunk through SSH too
#   sudo ./install.sh --config --apply         # also the apply step for approved config changes (P4.4)
#   sudo ./install.sh --config --apply --apply-ssh-key 'ssh-ed25519 AAAA... opsx-apply'
#   sudo ./install.sh --uninstall              # remove the wrapper, reader, settings, sudoers lines and SSH keys
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

WRAPPER_DST=/usr/local/bin/opsx-splunkctl
CONF=/etc/opsx/splunkctl.conf
SUDOERS=/etc/sudoers.d/opsx-splunkctl
SSH_USER=opsx-splunkctl
CONF_DST=/usr/local/bin/opsx-splunkconf
HELPER_DST=/usr/local/lib/opsx/splunkconf.py
CONF_SUDOERS=/etc/sudoers.d/opsx-splunkconf
CONF_SSH_USER=opsx-splunkconf
APPLY_DST=/usr/local/bin/opsx-splunkconf-apply
APPLY_SUDOERS=/etc/sudoers.d/opsx-splunkapply
APPLY_SSH_USER=opsx-splunkapply
STAMP=$(date +%Y%m%d%H%M%S)
MODE="" CONTAINER="" UNIT="" SPLUNK_HOME="" SPLUNK_USER="" SSH_KEY="" UNINSTALL=0 CONFIG=0 CONFIG_SSH_KEY="" CONFIG_FORWARD="" APPLY=0 APPLY_SSH_KEY=""
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WRAPPER_SRC="$HERE/opsx-splunkctl"
CONF_DIR="$HERE"
[ -r "$CONF_DIR/opsx-splunkconf" ] || CONF_DIR="$HERE/../splunk-config"

die() { echo "OpsX setup stopped: $*" >&2; exit 1; }
say() { echo "  $*"; }
safe() { case "$2" in ''|*[!A-Za-z0-9_./@:-]*) die "$1 may only use letters, digits and _ . / @ : -" ;; esac; }
keep() { [ -e "$1" ] && cp -p "$1" "$1.bak-$STAMP" && say "kept the old $1 as $1.bak-$STAMP" || true; }

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="${2:-}"; shift 2 ;;
    --container) CONTAINER="${2:-}"; shift 2 ;;
    --unit) UNIT="${2:-}"; shift 2 ;;
    --splunk-home) SPLUNK_HOME="${2:-}"; shift 2 ;;
    --splunk-user) SPLUNK_USER="${2:-}"; shift 2 ;;
    --ssh-key) SSH_KEY="${2:-}"; shift 2 ;;
    --wrapper) WRAPPER_SRC="${2:-}"; shift 2 ;;
    --config) CONFIG=1; shift ;;
    --config-ssh-key) CONFIG_SSH_KEY="${2:-}"; CONFIG=1; shift 2 ;;
    --config-forward) CONFIG_FORWARD="${2:-}"; shift 2 ;;
    --config-dir) CONF_DIR="${2:-}"; shift 2 ;;
    --apply) APPLY=1; CONFIG=1; shift ;;
    --apply-ssh-key) APPLY_SSH_KEY="${2:-}"; APPLY=1; CONFIG=1; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

case "$CONFIG_FORWARD" in *[!0-9]*) die "--config-forward needs a port number." ;; esac
[ "$(id -u)" = 0 ] || die "run it as root (sudo)."
[ "$(uname -s)" = Linux ] || die "Splunk control works on Linux servers only."

if [ "$UNINSTALL" = 1 ]; then
  echo "Removing OpsX Splunk control from $(hostname)…"
  [ -e "$WRAPPER_DST" ] && rm -f "$WRAPPER_DST" && say "removed $WRAPPER_DST"
  [ -e "$CONF" ] && mv "$CONF" "$CONF.bak-$STAMP" && say "moved $CONF to $CONF.bak-$STAMP"
  [ -e "$CONF_DST" ] && rm -f "$CONF_DST" && say "removed $CONF_DST"
  [ -e "$HELPER_DST" ] && rm -f "$HELPER_DST" && say "removed $HELPER_DST"
  [ -e "$APPLY_DST" ] && rm -f "$APPLY_DST" && say "removed $APPLY_DST"
  for f in "$SUDOERS" "$CONF_SUDOERS" "$APPLY_SUDOERS"; do [ -e "$f" ] && rm -f "$f" && say "removed $f"; done
  for u in "$SSH_USER" "$CONF_SSH_USER" "$APPLY_SSH_USER"; do
    if id "$u" >/dev/null 2>&1; then
      home=$(getent passwd "$u" | cut -d: -f6)
      [ -e "$home/.ssh/authorized_keys" ] && mv "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys.bak-$STAMP" && say "disabled the SSH key of $u"
      say "the user $u is kept (locked); remove it with: userdel -r $u"
    fi
  done
  echo "Done. Splunk itself was not touched. In OpsX, remove the set-up on the Splunk page › Control."
  exit 0
fi

[ -r "$WRAPPER_SRC" ] || die "the wrapper file isn't next to this script ($WRAPPER_SRC). Use the command OpsX shows, or --wrapper FILE."
head -c 200 "$WRAPPER_SRC" | grep -q 'OpsX Splunk control wrapper' || die "$WRAPPER_SRC isn't the OpsX wrapper."
if [ "$CONFIG" = 1 ]; then
  [ -r "$CONF_DIR/opsx-splunkconf" ] && [ -r "$CONF_DIR/splunkconf.py" ] || die "the configuration reader files aren't in $CONF_DIR (opsx-splunkconf, splunkconf.py)."
  head -c 300 "$CONF_DIR/opsx-splunkconf" | grep -q 'OpsX Splunk configuration reader' || die "$CONF_DIR/opsx-splunkconf isn't the OpsX reader."
fi
if [ "$APPLY" = 1 ]; then
  [ -r "$CONF_DIR/opsx-splunkconf-apply" ] || die "the apply step's file isn't in $CONF_DIR (opsx-splunkconf-apply)."
  head -c 300 "$CONF_DIR/opsx-splunkconf-apply" | grep -q 'OpsX Splunk configuration apply' || die "$CONF_DIR/opsx-splunkconf-apply isn't the OpsX apply step."
fi

# ---- How does Splunk run here? -------------------------------------------------------------------------------------
found=()
if [ -z "$MODE" ]; then
  if command -v docker >/dev/null 2>&1; then
    while IFS=$'\t' read -r name image; do
      case "$(echo "$image" | tr 'A-Z' 'a-z')" in *splunk*) found+=("docker:$name") ;; esac
    done < <(docker ps -a --format '{{.Names}}\t{{.Image}}' 2>/dev/null || true)
  fi
  if command -v systemctl >/dev/null 2>&1; then
    while read -r unit _; do
      case "$unit" in [Ss]plunk.service|[Ss]plunkd.service) found+=("systemd:${unit%.service}") ;; esac
    done < <(systemctl list-unit-files --type=service --no-legend 2>/dev/null || true)
  fi
  if [ ${#found[@]} -eq 0 ] && [ -x /opt/splunk/bin/splunk ]; then found+=("cli:/opt/splunk"); fi
  case ${#found[@]} in
    0) die "no Splunk found (no Splunk container, no Splunk systemd unit, no /opt/splunk). Say how it runs with --mode." ;;
    1) ;;
    *) die "more than one Splunk found: ${found[*]}. Pick one with --mode and --container / --unit / --splunk-home." ;;
  esac
  MODE="${found[0]%%:*}"
  case "$MODE" in
    docker) CONTAINER="${found[0]#docker:}" ;;
    systemd) UNIT="${found[0]#systemd:}" ;;
    cli) SPLUNK_HOME="${found[0]#cli:}" ;;
  esac
fi

case "$MODE" in
  docker) [ -n "$CONTAINER" ] || die "--mode docker needs --container NAME."
          safe CONTAINER "$CONTAINER"
          docker container inspect "$CONTAINER" >/dev/null 2>&1 || die "Docker has no container called $CONTAINER." ;;
  systemd) [ -n "$UNIT" ] || die "--mode systemd needs --unit NAME."
           safe UNIT "$UNIT"
           SPLUNK_HOME="${SPLUNK_HOME:-/opt/splunk}" ;;
  cli) SPLUNK_HOME="${SPLUNK_HOME:-/opt/splunk}"
       [ -x "$SPLUNK_HOME/bin/splunk" ] || die "$SPLUNK_HOME/bin/splunk not found; give --splunk-home." ;;
  *) die "--mode must be docker, systemd or cli." ;;
esac
if [ "$MODE" != docker ]; then
  safe SPLUNK_HOME "$SPLUNK_HOME"
  [ -n "$SPLUNK_USER" ] || SPLUNK_USER=$(stat -c %U "$SPLUNK_HOME/etc" 2>/dev/null || echo splunk)
  safe SPLUNK_USER "$SPLUNK_USER"
fi

echo "Setting up OpsX Splunk control on $(hostname)…"
say "Splunk runs as: $MODE${CONTAINER:+ (container $CONTAINER)}${UNIT:+ (unit $UNIT)}${SPLUNK_HOME:+ (home $SPLUNK_HOME, user $SPLUNK_USER)}"

# ---- Wrapper and settings ---------------------------------------------------------------------------------------------
if ! cmp -s "$WRAPPER_SRC" "$WRAPPER_DST" 2>/dev/null; then
  keep "$WRAPPER_DST"
  install -o root -g root -m 0755 "$WRAPPER_SRC" "$WRAPPER_DST.new"
  mv -f "$WRAPPER_DST.new" "$WRAPPER_DST"
  say "installed $WRAPPER_DST"
else
  say "$WRAPPER_DST is already this version"
fi
install -d -o root -g root -m 0755 /etc/opsx
tmp=$(mktemp /etc/opsx/.splunkctl.conf.XXXXXX)
{
  echo "# Written by the OpsX installer on $(date -u +%Y-%m-%dT%H:%M:%SZ). How Splunk runs on this server."
  echo "MODE=$MODE"
  case "$MODE" in
    docker) echo "CONTAINER=$CONTAINER" ;;
    systemd) echo "UNIT=$UNIT"; echo "SPLUNK_HOME=$SPLUNK_HOME"; echo "SPLUNK_USER=$SPLUNK_USER" ;;
    cli) echo "SPLUNK_HOME=$SPLUNK_HOME"; echo "SPLUNK_USER=$SPLUNK_USER" ;;
  esac
} > "$tmp"
if ! cmp -s <(grep -v '^#' "$tmp") <(grep -v '^#' "$CONF" 2>/dev/null); then
  keep "$CONF"
  chmod 0644 "$tmp" && chown root:root "$tmp" && mv -f "$tmp" "$CONF"
  say "wrote $CONF"
else
  rm -f "$tmp"
  say "$CONF already says this"
fi

# ---- SSH routes (only with --ssh-key / --config-ssh-key) -------------------------------------------------------------
# ssh_route USER PROGRAM SUDOERS KEY [PORT]: a locked user whose one key can only run PROGRAM (forced command). PROGRAM
# asks sudo for itself. With PORT the key may also forward to 127.0.0.1:PORT on this server, to nothing else.
ssh_route() {
  local user="$1" prog="$2" sudoers="$3" key="$4" port="${5:-}" fwd=no-port-forwarding v home line tmp
  if [ -n "$port" ]; then
    fwd="permitopen=\"127.0.0.1:$port\""
    # No listening ports for OpsX on this server either. OpenSSH before 7.8 doesn't know the option and would refuse the key.
    v=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
    [ -n "$v" ] && [ $((${v% *} * 100 + ${v#* })) -ge 708 ] && fwd="$fwd,permitlisten=\"127.0.0.1:1\""
  fi
  case "$key" in
    ssh-ed25519\ *|ssh-rsa\ *|ecdsa-sha2-nistp256\ *) ;;
    *) die "the SSH key for $user must be one public key line (ssh-ed25519 …)." ;;
  esac
  case "$key" in *$'\n'*|*\"*) die "the SSH key for $user must be a single line without quotes." ;; esac
  if ! id "$user" >/dev/null 2>&1; then
    useradd --system --create-home --shell /bin/sh "$user"
    say "created the user $user"
  fi
  passwd --lock "$user" >/dev/null 2>&1 || true
  home=$(getent passwd "$user" | cut -d: -f6)
  install -d -o "$user" -g "$(id -gn "$user")" -m 0700 "$home/.ssh"
  line="command=\"$prog\",$fwd,no-agent-forwarding,no-X11-forwarding,no-pty $key"
  if [ "$(cat "$home/.ssh/authorized_keys" 2>/dev/null)" != "$line" ]; then
    keep "$home/.ssh/authorized_keys"
    printf '%s\n' "$line" > "$home/.ssh/authorized_keys"
    chown "$user:$(id -gn "$user")" "$home/.ssh/authorized_keys"
    chmod 0600 "$home/.ssh/authorized_keys"
    say "set the SSH key of $user (it can only run $prog${port:+ and reach 127.0.0.1:$port})"
  fi
  tmp=$(mktemp "/etc/sudoers.d/.$(basename "$sudoers").XXXXXX")
  printf '%s\n' "# OpsX (ADR-0011/0014): the $user user may run $prog as root, nothing else." \
    "$user ALL=(root) NOPASSWD: $prog" "Defaults:$user !requiretty" > "$tmp"
  chmod 0440 "$tmp"
  visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "the sudoers line didn't pass visudo; nothing was changed in /etc/sudoers.d."; }
  if ! cmp -s "$tmp" "$sudoers" 2>/dev/null; then keep "$sudoers"; mv -f "$tmp" "$sudoers"; say "wrote $sudoers"; else rm -f "$tmp"; fi
}
# as_ssh USER PROGRAM REQUEST: what OpsX gets over SSH, through the same user, request and sudo rule.
as_ssh() { runuser -u "$1" -- env "SSH_ORIGINAL_COMMAND=$3" "$2" 2>&1 || true; }
[ -z "$SSH_KEY" ] || ssh_route "$SSH_USER" "$WRAPPER_DST" "$SUDOERS" "$SSH_KEY"

# ---- Configuration reader (only with --config) -----------------------------------------------------------------------
if [ "$CONFIG" = 1 ]; then
  [ "$MODE" = docker ] || [ "$SPLUNK_USER" != root ] || die "Splunk's files belong to root here; the reader never runs as root. Give --splunk-user."
  for pair in "$CONF_DIR/opsx-splunkconf:$CONF_DST:0755" "$CONF_DIR/splunkconf.py:$HELPER_DST:0644"; do
    src="${pair%%:*}"; rest="${pair#*:}"; dst="${rest%%:*}"; mode="${rest#*:}"
    install -d -o root -g root -m 0755 "$(dirname "$dst")"
    if ! cmp -s "$src" "$dst" 2>/dev/null; then
      keep "$dst"
      install -o root -g root -m "$mode" "$src" "$dst.new" && mv -f "$dst.new" "$dst"
      say "installed $dst"
    else
      say "$dst is already this version"
    fi
  done
  [ -z "$CONFIG_SSH_KEY" ] || ssh_route "$CONF_SSH_USER" "$CONF_DST" "$CONF_SUDOERS" "$CONFIG_SSH_KEY" "$CONFIG_FORWARD"
fi
if [ "$APPLY" = 1 ]; then
  if ! cmp -s "$CONF_DIR/opsx-splunkconf-apply" "$APPLY_DST" 2>/dev/null; then
    keep "$APPLY_DST"
    install -o root -g root -m 0755 "$CONF_DIR/opsx-splunkconf-apply" "$APPLY_DST.new" && mv -f "$APPLY_DST.new" "$APPLY_DST"
    say "installed $APPLY_DST (changes only Splunk local .conf files, for approved OpsX operations)"
  else
    say "$APPLY_DST is already this version"
  fi
  [ -z "$APPLY_SSH_KEY" ] || ssh_route "$APPLY_SSH_USER" "$APPLY_DST" "$APPLY_SUDOERS" "$APPLY_SSH_KEY"
fi

# ---- Check -----------------------------------------------------------------------------------------------------------
echo "Checking…"
out=$("$WRAPPER_DST" status 2>&1 || true)
echo "$out" | grep -q '^opsx_splunkctl=1' || die "the wrapper didn't answer as expected: $(echo "$out" | head -3 | tr '\n' ' ')"
state=$(echo "$out" | sed -n 's/^state=//p')
say "wrapper answers: state=$state ($(echo "$out" | sed -n 's/^detail=//p'))"
if "$WRAPPER_DST" 'rm -rf /' >/dev/null 2>&1; then die "the wrapper accepted a request it must refuse. Remove it (--uninstall) and report this."; fi
say "wrapper refuses anything else: ok"
if [ -n "$SSH_KEY" ]; then
  out=$(as_ssh "$SSH_USER" "$WRAPPER_DST" "'status'")
  case "$out" in *opsx_splunkctl=1*) say "wrapper answers the SSH user too: ok" ;; *) die "the wrapper didn't answer the user $SSH_USER: $(echo "$out" | head -3 | tr '\n' ' ')" ;; esac
fi
[ "$state" = unknown ] && say "note: the state is unknown; check the settings above match how Splunk runs here."
if [ "$CONFIG" = 1 ]; then
  out=$("$CONF_DST" info e30 2>&1 || true)
  case "$out" in
    OPSXCONF1\ *) say "configuration reader answers: ok (runs as the Splunk user, read-only)" ;;
    *) die "the configuration reader didn't answer as expected: $(echo "$out" | head -3 | tr '\n' ' ')" ;;
  esac
  if "$CONF_DST" 'rm -rf /' >/dev/null 2>&1; then die "the reader accepted a request it must refuse. Remove it (--uninstall) and report this."; fi
  say "reader refuses anything else: ok"
  if [ -n "$CONFIG_SSH_KEY" ]; then
    out=$(as_ssh "$CONF_SSH_USER" "$CONF_DST" "'info' 'e30'")
    case "$out" in OPSXCONF1\ *) say "reader answers the SSH user too: ok" ;; *) die "the reader didn't answer the user $CONF_SSH_USER: $(echo "$out" | head -3 | tr '\n' ' ')" ;; esac
  fi
fi
if [ "$APPLY" = 1 ]; then
  if "$APPLY_DST" read e30 >/dev/null 2>&1; then die "the apply step accepted a read request it must refuse. Remove it (--uninstall) and report this."; fi
  [ "$("$APPLY_DST" uname -s 2>/dev/null)" = Linux ] || die "the apply step didn't answer uname -s."
  [ -z "$APPLY_SSH_KEY" ] || runuser -u "$APPLY_SSH_USER" -- sudo -n -l "$APPLY_DST" >/dev/null 2>&1 || die "the user $APPLY_SSH_USER may not run the apply step with sudo."
  say "apply step answers and refuses anything else: ok (nothing was written)"
fi

# ---- What to enter in OpsX -------------------------------------------------------------------------------------------
iid=""
if t=$(curl -fsS -m 1 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null); then
  iid=$(curl -fsS -m 1 -H "X-aws-ec2-metadata-token: $t" http://169.254.169.254/latest/meta-data/instance-id 2>/dev/null || true)
fi
echo
echo "Done. Splunk itself was not touched."
echo "Next, in OpsX:"
echo "  1. Automation › Access › Servers & access: register this server (${iid:+EC2 instance id $iid, }address $(hostname -I 2>/dev/null | awk '{print $1}'))."
if [ -n "$SSH_KEY" ]; then
  echo "     Use the SSH connection for user $SSH_USER. Run Check access and trust the host key."
else
  echo "     Use an AWS SSM connection with document OpsX-SplunkControl (the SSM agent must be running here). Run Check access."
fi
echo "  2. Platforms › Splunk › this Splunk › Control › Set up: pick this server, that connection and the environment."
echo "  3. An operation policy that allows Start / Restart / Stop Splunk (Platforms › AWS › Accounts & access)."
if [ "$CONFIG" = 1 ]; then
  if [ -n "$CONFIG_SSH_KEY" ]; then
    echo "  4. Configuration: an SSH connection for user $CONF_SSH_USER, bound to this server (Check access, trust the host key);"
  else
    echo "  4. Configuration: an AWS SSM connection with document OpsX-SplunkConfig, bound to this server (Check access);"
  fi
  echo "     then Platforms › Splunk › Configuration › Access: pick this server, that connection and who may view."
fi
if [ "$APPLY" = 1 ]; then
  if [ -n "$APPLY_SSH_KEY" ]; then
    echo "  5. Editing: an SSH connection for user $APPLY_SSH_USER, bound to this server; pick it as the apply channel in Configuration › Access."
  else
    echo "  5. Editing: an AWS SSM connection with document OpsX-SplunkConfigApply, bound to this server; pick it as the apply channel in Configuration › Access."
  fi
fi
