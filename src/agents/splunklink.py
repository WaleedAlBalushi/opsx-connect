#!/usr/bin/env python3
"""Links this server's Splunk to OpsX (ADR-0018). Run as root: splunklink.py SESSION PUBLIC_KEY [PORT]

Asks for a Splunk admin sign-in here, uses it once against localhost, creates OpsX's read-only role, user and token, reads
the certificate Splunk really presents, and keeps the answer in /var/lib/opsx/splunk-link, encrypted for that OpsX only.
"""
import base64, getpass, hashlib, json, os, re, secrets, socket, ssl, subprocess, sys, tempfile, urllib.error, urllib.parse, urllib.request


def mapped_port():
    """The management port on this server: Docker may publish it under another number."""
    try:
        for c in subprocess.run(["docker", "ps", "--format", "{{.Names}} {{.Image}}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=15).stdout.splitlines():
            if "splunk" in c.lower():
                m = re.search(r":(\d+)\s*$", subprocess.run(["docker", "port", c.split()[0], "8089"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=15).stdout)
                return int(m.group(1)) if m else 8089
    except (OSError, subprocess.TimeoutExpired):
        pass
    return 8089


if sys.argv[1:] == ["port"]:  # for the connection script
    sys.exit(print(mapped_port()))
if len(sys.argv) < 3 or not re.match(r"^[0-9a-f-]{36}$", sys.argv[1]):
    sys.exit("Use the command OpsX shows.")
if os.geteuid() != 0:
    sys.exit("Run it with sudo.")
NONCE = sys.argv[1]
KEY = base64.b64decode(sys.argv[2])
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else mapped_port()
tty = open("/dev/tty")  # answers come from the terminal, also when the script itself is piped in
def ask(q):
    print(q, end="", file=sys.stderr, flush=True)
    return tty.readline().strip()
ctx = ssl._create_unverified_context()  # localhost only: this reads the certificate OpsX will pin
try:
    with socket.create_connection(("127.0.0.1", PORT), 8) as s, ctx.wrap_socket(s) as t:
        fp = hashlib.sha256(t.getpeercert(True)).hexdigest().upper()
except OSError as e:
    sys.exit("Splunk's management port %d doesn't answer on this server: %s" % (PORT, e))
fp = ":".join(fp[i:i + 2] for i in range(0, 64, 2))
user = ask("Splunk admin username: "); pw = getpass.getpass("Splunk admin password (used here only, not sent to OpsX): ")
auth = "Basic " + base64.b64encode((user + ":" + pw).encode()).decode()
def call(method, path, data=None, ok404=False):
    req = urllib.request.Request("https://127.0.0.1:%d%s%soutput_mode=json" % (PORT, path, "&" if "?" in path else "?"), method=method,
                                 data=urllib.parse.urlencode(data, True).encode() if data is not None else None, headers={"Authorization": auth})
    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if ok404 and e.code == 404:
            return None
        if e.code == 401:
            sys.exit("Splunk refused that sign-in. Nothing was changed.")
        sys.exit("Splunk answered %d to %s %s: %s" % (e.code, method, path, e.read(400).decode("utf-8", "replace")))
info = call("GET", "/services/server/info")["entry"][0]["content"]
print("Splunk %s on %s" % (info.get("version"), info.get("serverName")), file=sys.stderr)
print("This creates the role opsx_reader (search, health and licence reading only, all indexes), the user opsx_reader and a 90-day token.", file=sys.stderr)
if ask("Continue? [y/N] ").lower() != "y":
    sys.exit("Nothing was changed.")
# Read-only: list_health for the health report, license_read for the licensed volume (GET /services/licenser/*).
role = {"imported_roles": ["user"], "capabilities": ["list_health", "license_read"], "srchIndexesAllowed": ["*", "_internal", "_introspection"]}
if call("GET", "/services/authorization/roles/opsx_reader", ok404=True) is None:
    call("POST", "/services/authorization/roles", dict(role, name="opsx_reader"))
else:
    call("POST", "/services/authorization/roles/opsx_reader", role)
if call("GET", "/services/authentication/users/opsx_reader", ok404=True) is None:
    call("POST", "/services/authentication/users", {"name": "opsx_reader", "password": secrets.token_urlsafe(24) + "aA1!", "roles": ["opsx_reader"], "force-change-pass": "0"})
state = call("GET", "/services/admin/token-auth/tokens_auth", ok404=True)
if state and str(state["entry"][0]["content"].get("disabled")).lower() in ("1", "true"):
    if ask("Token sign-in is off in this Splunk. Switch it on (for the whole Splunk)? [y/N] ").lower() != "y":
        sys.exit("OpsX needs a token. The role and user were created; run this again when you're ready.")
    call("POST", "/services/admin/token-auth/tokens_auth", {"disabled": "false"})
new = call("POST", "/services/authorization/tokens", {"name": "opsx_reader", "audience": "OpsX", "expires_on": "+90d"})["entry"][0]["content"]
tok = new["token"]
body = json.dumps({"n": NONCE, "port": PORT, "username": "opsx_reader", "token": tok, "fingerprint": fp, "version": str(info.get("version")), "serverName": str(info.get("serverName"))}).encode()
parts = []
with tempfile.NamedTemporaryFile() as pub:
    pub.write(KEY)
    pub.flush()
    for i in range(0, len(body), 300):
        r = subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", pub.name, "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256"], input=body[i:i + 300], stdout=subprocess.PIPE, check=True)
        parts.append(base64.urlsafe_b64encode(r.stdout).decode().rstrip("="))
os.makedirs("/var/lib/opsx", 0o700, True)
fd = os.open("/var/lib/opsx/splunk-link.new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("OPSXLINK1." + ".".join(parts) + "\n")
os.replace("/var/lib/opsx/splunk-link.new", "/var/lib/opsx/splunk-link")


def retire_old_tokens():
    """Earlier runs left tokens behind. Splunk keeps the disabled ones in its list; an admin can delete them there."""
    old = [e["name"] for e in call("GET", "/services/authorization/tokens?count=0&username=opsx_reader")["entry"]
           if e["content"].get("claims", {}).get("sub") == "opsx_reader" and e["content"].get("status") == "enabled" and e["name"] != new["id"]]
    if old and ask("opsx_reader has %d older token(s). Disable them? Say no if another OpsX reads this Splunk. [Y/n] " % len(old)).lower() in ("", "y", "yes"):
        for i in old:
            call("POST", "/services/authorization/tokens/opsx_reader", {"id": i, "status": "disabled"})
        print("Disabled. The new token takes over as soon as OpsX has read it.", file=sys.stderr)


try:
    retire_old_tokens()
except (SystemExit, KeyError, TypeError, AttributeError, OSError) as e:  # the new token works; this is tidying up
    print("The older tokens were left as they are: %s" % e, file=sys.stderr)
print("Done. OpsX picks it up from here; only this OpsX can read it.", file=sys.stderr)
