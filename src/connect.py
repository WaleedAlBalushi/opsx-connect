#!/usr/bin/env python3
"""OpsX connection script (ADR-0021). One script for every environment: it looks where it runs and does what fits there.

In AWS CloudShell it connects the account, the servers you choose and the S3 bucket for application backups; on a Linux
server it connects that server.
It shows everything it will change and asks first. Run again where OpsX is connected already, it updates and repairs:
it compares what is there with this OpsX version, shows only what differs, asks once, and checks again afterwards.
Answers given before stay; nothing that works is replaced (SSH keys, Splunk tokens, roles).

  python3 ~/opsx-connect/connect.py --change   ask every question again (more servers, other answers)
  python3 ~/opsx-connect/connect.py --review   what it would create, written to ./opsx-review; changes nothing
  python3 ~/opsx-connect/connect.py --remove   removes the roles and documents it created in this AWS account
"""
# Runs on Python 3.6 and newer (older servers), standard library only.
import base64
import concurrent.futures
import glob
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import pathlib
import pwd
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
P = json.loads((HERE / "params.json").read_text())
TAG, SESSION = P["tag"], P["session"]
# The session's public key for the Splunk link, as splunklink.py takes it: base64 of the PEM.
PUB = base64.b64encode(("-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % "\n".join(P["der"][i:i + 64] for i in range(0, len(P["der"]), 64))).encode()).decode()


def template():
    return json.loads((HERE / "agents" / "iam-template.json").read_text().replace("@@TAG@@", TAG).replace("@@EXTERNAL_ID@@", P["ext"]))


def signed(text):
    """OpsX takes progress and answers only with the enrollment code of the command that was copied."""
    return hmac.new(P["token"].encode(), text.encode(), "sha256").hexdigest()
SERVER_DOCS = ["OpsX-FileRead", "OpsX-RecoveryExport", "OpsX-SplunkConfig"]
CONTROL_DOCS = ["OpsX-SplunkControl"]
CHANGE_DOCS = ["OpsX-SplunkConfigApply"]
CONTROL = "Let OpsX read the Splunk service's status and logs, and start, stop or restart it? Each start, stop or restart needs approval in OpsX."
STACK = "OpsX-Connect-" + TAG
REPORT = "/opsx/connect/" + TAG
SSM_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"

# The recovery agent learns OpsX's plan-signing key and where it may send packages (exports run only signed plans).
REC_ARGS = (["--signing-key", P["sign"]] if re.match(r"^[A-Za-z0-9+/=]{40,200}$", P.get("sign") or "") else []) + [
    x for s in P.get("stores", []) if re.match(r"^(folder:/[A-Za-z0-9_./@+-]{1,200}|https?://[A-Za-z0-9.\-:\[\]]{1,200}|s3:[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])$", s) for x in ("--store", s)]

# Each installer: its files, how it's run (inside a folder holding them, as root), and what proves it's there.
GROUPS = ['G=""', 'for g in adm splunk; do getent group "$g" >/dev/null && G="$G --group $g"; done']
LINKER = "install -d -m 0755 /usr/local/lib/opsx && install -m 0755 splunklink.py /usr/local/lib/opsx/splunklink.py"
SPLUNK_FILES = {"opsx-splunkctl": "opsx-splunkctl", "opsx-splunkconf": "opsx-splunkconf", "splunkconf.py": "splunkconf.py", "install.sh": "splunk-install.sh", "splunklink.py": "splunklink.py"}
BUNDLES = {
    "OpsX-Install-Files": ({"opsx-fsread": "opsx-fsread", "fsread.py": "fsread.py", "install.sh": "files-install.sh"}, GROUPS + ["bash ./install.sh $G"], "/usr/local/bin/opsx-fsread"),
    "OpsX-Install-Recovery": ({"opsx-recover": "opsx-recover", "recover.py": "recover.py", "install.sh": "recovery-install.sh",
                               "README-RESTORE.md": "README-RESTORE.md"}, ["bash ./install.sh " + " ".join(map(shlex.quote, REC_ARGS))], "/usr/local/bin/opsx-recover"),
    "OpsX-Install-Splunk": (SPLUNK_FILES, [LINKER, "bash ./install.sh --config"], "/usr/local/bin/opsx-splunkconf"),
    "OpsX-Install-SplunkChange": (dict(SPLUNK_FILES, **{"opsx-splunkconf-apply": "opsx-splunkconf-apply"}), [LINKER, "bash ./install.sh --config --apply"], "/usr/local/bin/opsx-splunkconf-apply"),
}
# Where the installers put each file, byte for byte: what is installed is compared with this bundle.
INSTALLED = {
    "OpsX-Install-Recovery": {"opsx-recover": "/usr/local/bin/opsx-recover", "recover.py": "/usr/local/lib/opsx/recover.py", "README-RESTORE.md": "/usr/local/lib/opsx/README-RESTORE.md"},
    "OpsX-Install-Files": {"opsx-fsread": "/usr/local/bin/opsx-fsread", "fsread.py": "/usr/local/lib/opsx/fsread.py"},
    "OpsX-Install-Splunk": {"opsx-splunkconf": "/usr/local/bin/opsx-splunkconf", "opsx-splunkctl": "/usr/local/bin/opsx-splunkctl", "splunkconf.py": "/usr/local/lib/opsx/splunkconf.py",
                            "splunklink.py": "/usr/local/lib/opsx/splunklink.py"},
}
LABELS = {"OpsX-Install-Recovery": "Discovery and backup agent", "OpsX-Install-Files": "File reader", "OpsX-Install-Splunk": "Splunk tools", "OpsX-Install-SplunkChange": "Splunk change tools"}
SSH_USERS = {"OpsX-Install-Recovery": ["opsx-recover"], "OpsX-Install-Files": ["opsx-fsread"], "OpsX-Install-Splunk": ["opsx-splunkconf"]}
LINK_FILE = "/var/lib/opsx/splunk-link"
RECOVERY_CONF = "/etc/opsx/recovery.conf"
ENVS = {"p": "production", "s": "staging", "t": "test", "l": "lab"}
SPLUNK_CHECK = [
    'S=no; [ -x /opt/splunk/bin/splunk ] && S=yes',
    'systemctl list-unit-files --type=service --no-legend 2>/dev/null | grep -qiE "^splunkd?\\.service" && S=yes',
    'docker ps 2>/dev/null | grep -qi splunk && S=yes',
    'echo "splunk=$S"; cat /var/lib/opsx/splunk-link 2>/dev/null || true',
]


class Stop(Exception):
    pass


def say(text=""):
    print(text, flush=True)


def ask_line(question):
    with open("/dev/tty") as tty:
        print(question, end="", flush=True)
        line = tty.readline()
        if not line:
            raise Stop("No answer.")
        return line.strip()


def ask(question, default=False):
    a = ask_line("%s [%s] " % (question, "Y/n" if default else "y/N")).lower()
    return default if not a else a in ("y", "yes")


def ask_environment():
    a = ask_line("What is this environment: lab, test, staging or production? (Enter = production, the strictest) ").lower()
    return a if a in ("lab", "test", "staging") else "production"


def agent(name):
    return (HERE / "agents" / name).read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest()


# ---- SSM documents that install OpsX's own agents ----------------------------------------------------------------------

def installer_version(name):
    """The version an SSM installer reports. The run line is part of it: a new signing key or store installs again."""
    files, run, _ = BUNDLES[name]
    return sha(("\n".join("%s:%s" % (n, sha(agent(f))) for n, f in files.items()) + "\n" + "\n".join(run)).encode())[:16]


def installer_document(name):
    """Fixed content, two allowed words: `check` says what is there, `install` is safe to repeat. OpsX can't change it."""
    files, run, present = BUNDLES[name]
    version = installer_version(name)
    mark = "/etc/opsx/installed-" + name.lower()
    lines = [
        "#!/bin/bash", "set -euo pipefail", "umask 077", "set -- {{ commandLine }}",
        "have=$(cat %s 2>/dev/null || true)" % mark, '[ -x %s ] || have=""' % present,
        'if [ "$1" = check ]; then', 'echo "OPSXINSTALL1 %s have=${have:-none} want=%s"' % (name, version),
    ]
    lines += SPLUNK_CHECK if name == "OpsX-Install-Splunk" else []
    lines += ["exit 0", "fi", "exec 9>/run/opsx-install.lock; flock -w 400 9", "D=$(mktemp -d /root/opsx-enroll.XXXXXX)", "trap 'rm -rf \"$D\"' EXIT"]
    for n, f in files.items():
        b = base64.b64encode(gzip.compress(agent(f), 9)).decode()
        lines += ["base64 -d <<'OPSXB64' | gzip -dc > \"$D/%s\"" % n] + [b[i:i + 200] for i in range(0, len(b), 200)] + ["OPSXB64"]
    lines += ['cd "$D"'] + ["echo '%s  %s' | sha256sum -c --quiet -" % (sha(agent(f)), n) for n, f in files.items()] + run
    lines += ["install -d -m 0755 /etc/opsx && echo %s > %s" % (version, mark), 'echo "OPSXINSTALL1 %s have=%s want=%s"' % (name, version, version)]
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "OpsX onboarding (ADR-0018): installs the agent files embedded in this document (%s) with OpsX's own installer. Accepts only 'check' or 'install'." % version,
        "parameters": {"commandLine": {"type": "String", "description": "check or install", "allowedPattern": "^'(check|install)'$"}},
        "mainSteps": [{"action": "aws:runShellScript", "name": "opsxInstall", "inputs": {"timeoutSeconds": "600", "runCommand": lines}}],
    })


def documents(control, change):
    out = {d: (HERE / "agents" / (d + ".json")).read_text() for d in SERVER_DOCS + (CONTROL_DOCS if control else []) + (CHANGE_DOCS if change else [])}
    for n in BUNDLES:
        if change or n != "OpsX-Install-SplunkChange":
            out[n] = installer_document(n)
    return out


# ---- AWS ----------------------------------------------------------------------------------------------------------------

def aws(args, region=None, allow=None):
    cmd = ["aws"] + args + (["--region", region] if region else []) + ["--output", "json"]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=dict(os.environ, AWS_PAGER=""))
    if r.returncode:
        if allow and re.search(allow, r.stderr):
            return None
        raise Stop("AWS said no to '%s': %s" % (" ".join(args[:2]), (r.stderr.strip().splitlines() or ["no detail"])[-1][:300]))
    try:
        return json.loads(r.stdout) if r.stdout.strip() else {}
    except ValueError:
        return {}


class Aws:
    def __init__(self):
        self.account = aws(["sts", "get-caller-identity"])["Account"]
        self.report_region = None
        self.state = {"v": 1, "s": SESSION, "stage": "discovering", "account": self.account, "regions": [], "cost": False, "control": False, "change": False, "env": "production", "servers": [], "msg": ""}

    def report(self, stage=None, msg=None):
        """Progress for OpsX's page: one SSM parameter with names and states, never a secret. Failing to write it is no reason to stop."""
        if stage:
            self.state["stage"] = stage
        if msg is not None:
            self.state["msg"] = msg[:300]
            if msg:
                say(msg)
        if self.report_region:
            text = json.dumps(self.state, separators=(",", ":"))
            if len(text) > 3900:  # a standard parameter holds 4 KB, with the signature in front
                text = json.dumps(dict(self.state, servers=[dict(s, n=s["n"][:12], d="") for s in self.state["servers"]]), separators=(",", ":"))
            try:
                aws(["ssm", "put-parameter", "--name", REPORT, "--type", "String", "--overwrite", "--value", signed(text) + text], self.report_region)
            except Stop:
                pass

    def instances(self):
        regions = [r["RegionName"] for r in aws(["ec2", "describe-regions"], os.environ.get("AWS_REGION") or "us-east-1")["Regions"]]

        def one(region):
            found = aws(["ec2", "describe-instances", "--filters", "Name=instance-state-name,Values=running,stopped"], region, allow="OptInRequired|AuthFailure|UnauthorizedOperation") or {}
            out = []
            for res in found.get("Reservations", []):
                for i in res["Instances"]:
                    tags = {t["Key"]: t["Value"] for t in i.get("Tags", [])}
                    out.append({"id": i["InstanceId"], "region": region, "name": tags.get("Name", ""), "ip": i.get("PrivateIpAddress", ""), "state": i["State"]["Name"], "vpc": i.get("VpcId"),
                                "sgs": [g["GroupId"] for g in i.get("SecurityGroups", [])], "profile": (i.get("IamInstanceProfile") or {}).get("Arn"), "windows": i.get("Platform") == "windows", "tags": tags})
            return out

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            return [i for part in pool.map(one, regions) for i in part]


def label(i):
    return "%s (%s, %s%s)" % (i["name"] or i["id"], i["id"] if i["name"] else "no name", i["region"], ", stopped" if i["state"] != "running" else "")


def pick(question, items, mark=None, many=True):
    for n, i in enumerate(items, 1):
        say("  %d) %s%s" % (n, label(i), mark(i) if mark else ""))
    while True:
        a = ask_line(question).lower().replace(" ", "")
        if many and a == "all":
            return items
        if many and a in ("", "none"):
            return []
        if re.match(r"^\d+(,\d+)*$", a) and all(1 <= int(x) <= len(items) for x in a.split(",")) and (many or "," not in a):
            return [items[int(x) - 1] for x in dict.fromkeys(a.split(","))]
        say("Type numbers from the list%s." % (", all, or Enter for none" if many else ""))


def role_of(profile_arn):
    roles = aws(["iam", "get-instance-profile", "--instance-profile-name", profile_arn.split("/")[-1]])["InstanceProfile"]["Roles"]
    return roles[0] if roles else None


def ensure_profile(name, policies):
    """A role for EC2 instances with the given managed policies, and its instance profile. Looks first."""
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    if aws(["iam", "get-role", "--role-name", name], allow="NoSuchEntity") is None:
        aws(["iam", "create-role", "--role-name", name, "--tags", "Key=opsx:instance,Value=" + TAG, "--assume-role-policy-document", trust])
    for p in policies:
        aws(["iam", "attach-role-policy", "--role-name", name, "--policy-arn", p])
    have = aws(["iam", "get-instance-profile", "--instance-profile-name", name], allow="NoSuchEntity")
    if have is None:
        aws(["iam", "create-instance-profile", "--instance-profile-name", name])
    if not (have or {}).get("InstanceProfile", {}).get("Roles"):
        aws(["iam", "add-role-to-instance-profile", "--instance-profile-name", name, "--role-name", name])
    return aws(["iam", "get-role", "--role-name", name])["Role"]["Arn"]


def pause(seconds):
    time.sleep(seconds if P.get("poll", 2) else 0)


def cfn_deploy(stack, region, path, params, tag):
    """Creates or updates a stack. A principal made seconds ago isn't known everywhere yet; AWS then rolls back, so it cleans up and tries again."""
    for n in range(4):
        try:
            return aws(["cloudformation", "deploy", "--stack-name", stack, "--template-file", path, "--capabilities", "CAPABILITY_NAMED_IAM", "--no-fail-on-empty-changeset", "--tags", tag,
                        "--parameter-overrides"] + params, region)
        except Stop:
            status = [s.get("StackStatus") for s in (aws(["cloudformation", "describe-stacks", "--stack-name", stack], region, allow="does not exist") or {}).get("Stacks", [])]
            if n == 3 or (status and status[0] != "ROLLBACK_COMPLETE"):
                raise
            say("AWS doesn't know OpsX's role everywhere yet; trying again in 15 seconds…")
            if status:  # a first creation that rolled back holds nothing and blocks the next try
                aws(["cloudformation", "delete-stack", "--stack-name", stack], region)
                aws(["cloudformation", "wait", "stack-delete-complete", "--stack-name", stack], region)
            pause(15)


def deploy_stack(region, principal, **on):
    """Creates or updates OpsX's roles in this account."""
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        json.dump(template(), f)
        f.flush()
        return cfn_deploy(STACK, region, f.name, ["Principal=" + principal] + [k + "=" + ("yes" if v else "no") for k, v in sorted(on.items())], "opsx:instance=" + TAG)


def attach_profile(i, name):
    for n in range(8):  # a new profile takes a few seconds to be known everywhere
        if aws(["ec2", "associate-iam-instance-profile", "--instance-id", i["id"], "--iam-instance-profile", "Name=" + name], i["region"], allow="InvalidParameterValue" if n < 7 else None) is not None:
            return
        pause(5)


def doc_state(region, name, content):
    """missing, same, differs (OpsX's own, may be updated) or foreign (someone else's: never touched)."""
    have = aws(["ssm", "get-document", "--name", name], region, allow="InvalidDocument")
    if have is None:
        return "missing"
    if json.loads(have["Content"]) == json.loads(content):
        return "same"
    return "differs" if mine(region, name) else "foreign"


def foreign(name, region):
    return Stop("%s in %s exists with other content and OpsX didn't create it. Compare it with --review, then rename or delete it." % (name, region))


def ensure_document(region, name, content):
    """Changes a document only when OpsX created it (tag opsx:instance) or its content is already the same."""
    have = aws(["ssm", "get-document", "--name", name], region, allow="InvalidDocument")
    if have is None:
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            f.write(content)
            f.flush()
            aws(["ssm", "create-document", "--name", name, "--document-type", "Command", "--document-format", "JSON", "--content", "file://" + f.name, "--tags", "Key=opsx:instance,Value=" + TAG], region)
        return "created"
    if json.loads(have["Content"]) == json.loads(content):
        return "already right"
    if not mine(region, name):
        raise foreign(name, region)
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        f.write(content)
        f.flush()
        v = aws(["ssm", "update-document", "--name", name, "--document-format", "JSON", "--content", "file://" + f.name, "--document-version", "$LATEST"], region)["DocumentDescription"]["DocumentVersion"]
    aws(["ssm", "update-document-default-version", "--name", name, "--document-version", v], region)
    return "updated"


def mine(region, name):
    tags = (aws(["ssm", "list-tags-for-resource", "--resource-type", "Document", "--resource-id", name], region, allow="InvalidResource|InvalidDocument") or {}).get("TagList", [])
    return any(t["Key"] == "opsx:instance" and t["Value"] == TAG for t in tags)


def online(region):
    return {x["InstanceId"] for x in aws(["ssm", "describe-instance-information", "--filters", "Key=PingStatus,Values=Online"], region)["InstanceInformationList"]}


def send(i, document, word):
    cid = aws(["ssm", "send-command", "--document-name", document, "--instance-ids", i["id"], "--parameters", json.dumps({"commandLine": ["'%s'" % word]}), "--comment", "OpsX connect: " + word], i["region"])["Command"]["CommandId"]
    for _ in range(300):
        time.sleep(P.get("poll", 2))
        r = aws(["ssm", "get-command-invocation", "--command-id", cid, "--instance-id", i["id"]], i["region"], allow="InvocationDoesNotExist")
        if r and r["Status"] not in ("Pending", "InProgress", "Delayed"):
            return r["Status"] == "Success", r.get("StandardOutputContent", ""), r.get("StandardErrorContent", "")
    return False, "", "No answer from the server in time."


def session_plugin():
    """Session Manager's plugin lets the script open the Splunk sign-in on the server itself."""
    if shutil.which("session-manager-plugin"):
        return True
    if not shutil.which("rpm") or os.uname().machine != "x86_64":
        return False
    say("The AWS Session Manager plugin isn't here. With it, you can sign in to Splunk on the servers from this terminal.")
    if not ask("Install it here in CloudShell, from AWS's own download address?", True):
        return False
    url = "https://s3.amazonaws.com/session-manager-downloads/plugin/latest/linux_64bit/session-manager-plugin.rpm"
    with tempfile.TemporaryDirectory() as d:
        try:
            urllib.request.urlretrieve(url, d + "/p.rpm")
            subprocess.run(["sudo", "rpm", "-i", d + "/p.rpm"], check=True)
        except (OSError, subprocess.CalledProcessError) as e:
            say("It couldn't be installed (%s). OpsX's page shows one short command to run on the Splunk server instead." % e)
    return shutil.which("session-manager-plugin") is not None


def link_splunk(a, i, row, plugin, decided=None):
    """Splunk was found: the read-only user needs a Splunk admin, who signs in on the server. The answer stays there, encrypted for OpsX.
    `decided`: an update already knows whether a sign-in is needed (True) or the one OpsX holds works (False)."""
    if decided is False:
        return None
    ok, out, err = send(i, "OpsX-Install-Splunk", "install")
    if not ok:
        why = next((x for x in (err + "\n" + out).splitlines() if "stopped" in x), (err.strip().splitlines() or ["no detail"])[-1])
        row["d"] = why[:120]
        return a.report(msg="%s: the Splunk tools weren't installed. %s" % (label(i), why[:200]))
    if decided is None and "OPSXLINK1." in send(i, "OpsX-Install-Splunk", "check")[1] and not ask("%s was linked before%s. Make a new Splunk token for OpsX?" % (i["name"] or i["id"], "" if i["id"] in P["linked"] else ", but OpsX has no connection for it now"), i["id"] not in P["linked"]):
        return None
    if not plugin:
        return a.report(msg="%s: OpsX's page shows the one command for the Splunk sign-in." % label(i))
    say("\nSplunk on %s: sign in with a Splunk admin. It's typed on that server and never sent to OpsX." % (i["name"] or i["id"]))
    cmd = "sudo python3 -I /usr/local/lib/opsx/splunklink.py %s %s" % (SESSION, PUB)
    subprocess.call(["aws", "ssm", "start-session", "--region", i["region"], "--target", i["id"], "--document-name", "AWS-StartInteractiveCommand", "--parameters", json.dumps({"command": [cmd]})])
    row["d"] = "Splunk linked" if "OPSXLINK1." in send(i, "OpsX-Install-Splunk", "check")[1] else "Splunk found, not linked yet"
    return a.report()


def port_need(host, i, port=8089):
    """None when OpsX reaches Splunk's port already (or this isn't for here), "other" for another network, "open" when a rule is missing."""
    if not host or host["id"] == i["id"] or not host["ip"] or not i["sgs"]:
        return None
    for g in aws(["ec2", "describe-security-groups", "--group-ids"] + i["sgs"], i["region"])["SecurityGroups"]:
        for p in g["IpPermissions"]:
            if p["IpProtocol"] not in ("tcp", "-1") or (p["IpProtocol"] == "tcp" and not p["FromPort"] <= port <= p["ToPort"]):
                continue
            if any(x["GroupId"] in host["sgs"] for x in p.get("UserIdGroupPairs", [])) or any(ipaddress.ip_address(host["ip"]) in ipaddress.ip_network(x["CidrIp"]) for x in p.get("IpRanges", [])):
                return None
    return "other" if host["vpc"] != i["vpc"] or host["region"] != i["region"] or not host["sgs"] else "open"


def upload_need(host, i):
    """Can server i reach OpsX's upload-only port (recovery packages)? None (yes, or not for here), "other" (another
    network) or "open" (a rule on the OpsX server's security group is missing)."""
    port = P.get("upload")
    if not port or not host or host["id"] == i["id"] or not host["sgs"] or not i["sgs"]:
        return None
    for g in aws(["ec2", "describe-security-groups", "--group-ids"] + host["sgs"], host["region"])["SecurityGroups"]:
        for p in g["IpPermissions"]:
            if p["IpProtocol"] not in ("tcp", "-1") or (p["IpProtocol"] == "tcp" and not p["FromPort"] <= port <= p["ToPort"]):
                continue
            if any(x["GroupId"] in i["sgs"] for x in p.get("UserIdGroupPairs", [])) or (i["ip"] and any(ipaddress.ip_address(i["ip"]) in ipaddress.ip_network(x["CidrIp"]) for x in p.get("IpRanges", []))):
                return None
    return "other" if host["vpc"] != i["vpc"] or host["region"] != i["region"] else "open"


def open_upload(host, i):
    port = P["upload"]
    aws(["ec2", "authorize-security-group-ingress", "--group-id", host["sgs"][0], "--ip-permissions",
         json.dumps([{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "UserIdGroupPairs": [{"GroupId": i["sgs"][0], "Description": "OpsX: recovery package uploads"}]}])], host["region"], allow="InvalidPermission.Duplicate")
    say("  %s may send backup packages to OpsX (TCP %d, upload only)" % (label(i), port))


def open_port(host, i, port=8089, decided=None):
    """OpsX reads Splunk over its management port. Opens it for the OpsX server's security group only, when asked (or already approved)."""
    need = port_need(host, i, port)
    if need == "other":
        return say("%s is in another network than OpsX. Allow TCP %d from the OpsX server's private address there." % (label(i), port))
    if need == "open" and (decided or (decided is None and ask("Allow TCP %d to %s from the OpsX server's security group only (%s)?" % (port, i["name"] or i["id"], host["sgs"][0])))):
        aws(["ec2", "authorize-security-group-ingress", "--group-id", i["sgs"][0], "--ip-permissions",
             json.dumps([{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "UserIdGroupPairs": [{"GroupId": host["sgs"][0], "Description": "OpsX reads Splunk"}]}])], i["region"], allow="InvalidPermission.Duplicate")
        say("  allowed")


# ---- Backup storage on S3 (ADR-0016 amendment 4) ------------------------------------------------------------------------
# One bucket of this account holds every application's Restic repository. Stack OpsX-Backup-Storage (in the bucket's
# Region) makes three roles OpsX's own role may use, that right on OpsX's role, and the bucket policy; two lifecycle rules
# are added next to the bucket's own. OpsX then tests the roles, customer isolation and Restic by itself.

BACKUP_STACK = "OpsX-Backup-Storage"
BACKUP_RULES = [
    {"ID": "opsx-exports-expire", "Status": "Enabled", "Filter": {"Prefix": "exports/"}, "Expiration": {"Days": 7}},
    {"ID": "opsx-abort-unfinished-uploads", "Status": "Enabled", "Filter": {"Prefix": ""}, "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 1}},
]
PROBE = "probe/connect-deletion-check.txt"
STORAGE_ROLES = ("roles OpsXBackupWriter (a server's backups: its own folder, no deleting), OpsXBackupReader (retrieval: read only) and "
                 "OpsXBackupMaintainer (OpsX's upkeep), OpsX's right to use them, a bucket policy (HTTPS only; only OpsXBackupMaintainer deletes backup data)")


def rule_key(r):
    """What makes a lifecycle rule OpsX's: AWS may return it in another shape than it was sent (an empty filter, an old
    top-level Prefix), so only these values are compared."""
    f = r.get("Filter") or {}
    return (str(r.get("ID")), r.get("Status"), f.get("Prefix", r.get("Prefix", "")) or "",
            (r.get("Expiration") or {}).get("Days"), (r.get("AbortIncompleteMultipartUpload") or {}).get("DaysAfterInitiation"))


def backup_template_path():
    return str(HERE / "agents" / "backup-storage.yaml")


def buckets(account):
    """This account's S3 buckets with their Regions."""
    names = [b["Name"] for b in (aws(["s3api", "list-buckets"]) or {}).get("Buckets", [])][:60]

    def where_is(n):
        r = aws(["s3api", "get-bucket-location", "--bucket", n, "--expected-bucket-owner", account], allow="AccessDenied|NoSuchBucket|AllAccessDisabled")
        loc = None if r is None else (r.get("LocationConstraint") or "us-east-1")
        return None if loc is None else (n, "eu-west-1" if loc == "EU" else loc)

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return [x for x in pool.map(where_is, names) if x]


def backup_stack(region):
    st = (aws(["cloudformation", "describe-stacks", "--stack-name", BACKUP_STACK], region, allow="does not exist") or {}).get("Stacks", [])
    return st[0] if st else None


def choose_bucket(have, change):
    """The backup bucket: the one OpsX uses or this account's stack names, else asked once. None = no backup storage now."""
    known = (P.get("storage") or {}).get("bucket")
    if not known:
        for r in sorted({r for _, r in have}):
            st = backup_stack(r)
            if st:
                known = {p["ParameterKey"]: p["ParameterValue"] for p in st.get("Parameters", [])}.get("Bucket")
                break
    mine = next((b for b in have if b[0] == known), None)
    if mine and not change:
        return mine
    say("\nWhere should OpsX keep application backups? Each server sends its backups straight to this S3 bucket, encrypted by Restic.")
    for n, (b, r) in enumerate(have, 1):
        say("  %d) %s (%s)%s" % (n, b, r, "  <- now" if mine and b == mine[0] else ""))
    while True:
        x = ask_line("Number (Enter = %s): " % ("keep " + mine[0] if mine else "no backup storage now")).strip()
        if not x:
            return mine
        if x.isdigit() and 1 <= int(x) <= len(have):
            return have[int(x) - 1]
        say("Type a number from the list, or Enter.")


def storage_plan(a, principal, change):
    """What the backup bucket still needs: {bucket, region, todo, fine, blocked, stack, rules}. None = no backup storage."""
    if principal and principal.split(":")[4] != a.account:
        say("Backup storage: OpsX runs in another AWS account; its bucket is set up there.")
        return None
    have = buckets(a.account)
    if not have:
        say("Backup storage: this account has no S3 bucket. Create one (Block Public Access on), then run this again to use it.")
        return None
    pick_ = choose_bucket(have, change)
    if not pick_:
        return None
    bucket, region = pick_
    s = {"bucket": bucket, "region": region, "todo": [], "fine": [], "blocked": None, "stack": True, "rules": None}
    pol = (aws(["s3api", "get-bucket-policy", "--bucket", bucket], allow="NoSuchBucketPolicy") or {}).get("Policy") or ""
    if pol and "OpsXBackup" not in pol:
        s["blocked"] = "bucket %s has a bucket policy OpsX didn't make, and OpsX never replaces one. Merge OpsX's statements by hand (--review shows them) or choose another bucket with --change" % bucket
        s["todo"].append("Backup storage skipped: " + s["blocked"])
        return s
    rules = (aws(["s3api", "get-bucket-lifecycle-configuration", "--bucket", bucket], allow="NoSuchLifecycleConfiguration") or {}).get("Rules", [])
    theirs = [r for r in rules if not str(r.get("ID", "")).startswith("opsx-")]
    if sorted(map(rule_key, (r for r in rules if r not in theirs))) != sorted(map(rule_key, BACKUP_RULES)):
        s["rules"] = theirs + BACKUP_RULES
    st = backup_stack(region)
    if st and principal:
        params = {p["ParameterKey"]: p["ParameterValue"] for p in st.get("Parameters", [])}
        body = (aws(["cloudformation", "get-template", "--stack-name", BACKUP_STACK], region) or {}).get("TemplateBody")
        status = st.get("StackStatus", "")
        s["stack"] = not (status.endswith("_COMPLETE") and "ROLLBACK" not in status and isinstance(body, str)
                          and body.strip() == pathlib.Path(backup_template_path()).read_text().strip()
                          and params == {"Bucket": bucket, "Principal": principal, "PrincipalRoleName": principal.split("/")[-1]})
    if s["stack"]:
        s["todo"].append("Backup storage in bucket %s (%s), stack %s %s: %s" % (bucket, region, BACKUP_STACK, "(update)" if st else "(new)", STORAGE_ROLES))
    if s["rules"] is not None:
        s["todo"].append("Bucket %s: lifecycle rules exports/ deleted after 7 days, unfinished uploads after 1 day%s" % (bucket, " (its own %d rule(s) kept)" % len(theirs) if theirs else ""))
    if not s["todo"]:
        s["fine"].append("backup storage in bucket %s" % bucket)
    pab = (aws(["s3api", "get-public-access-block", "--bucket", bucket], allow="NoSuchPublicAccessBlockConfiguration") or {}).get("PublicAccessBlockConfiguration", {})
    if not all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
        say("Note: Block Public Access is not fully on for bucket %s. OpsX leaves it as it is; its storage test will flag it." % bucket)
    return s


def deletion_check(bucket):
    """Deletion protection, proven with the person's own sign-in: AWS must refuse to delete backup data for anyone but
    OpsX's upkeep role. The probe object stays; OpsX's storage test removes it."""
    # The AWS CLI takes --body only as a path to a regular file (not /dev/null).
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as body:
        body.write("OpsX deletion check: AWS must refuse to delete this for anyone but OpsXBackupMaintainer.\n")
        body.flush()
        for n in range(4):  # a new bucket policy takes a few seconds to be in force everywhere
            aws(["s3api", "put-object", "--bucket", bucket, "--key", PROBE, "--body", body.name])
            if aws(["s3api", "delete-object", "--bucket", bucket, "--key", PROBE], allow="AccessDenied") is None:
                return True, "bucket %s is ready: AWS refused to delete backup data with your own sign-in, as it should. OpsX now tests roles, customer isolation and Restic by itself." % bucket
            pause(5)
    return False, "AWS let your own sign-in delete %s, so the bucket policy isn't in force. Run this again; if it repeats, look at stack %s." % (PROBE, BACKUP_STACK)


def apply_storage(a, s, principal):
    """Applies the backup storage plan, proves deletion protection, and tells OpsX the bucket (it registers and tests it)."""
    b, r = s["bucket"], s["region"]
    if s["blocked"]:
        a.state["storage"] = {"b": b, "r": r, "s": "failed", "d": s["blocked"][:200]}
        return
    if not s["todo"] and (P.get("storage") or {}).get("bucket") == b:
        a.state["storage"] = {"b": b, "r": r, "s": "ok", "d": "unchanged"}
        return
    if s["stack"]:
        say("Backup storage: stack %s in %s…" % (BACKUP_STACK, r))
        cfn_deploy(BACKUP_STACK, r, backup_template_path(), ["Bucket=" + b, "Principal=" + principal, "PrincipalRoleName=" + principal.split("/")[-1]], "opsx:part=backup-storage")
    if s["rules"] is not None:
        aws(["s3api", "put-bucket-lifecycle-configuration", "--bucket", b, "--lifecycle-configuration", json.dumps({"Rules": s["rules"]})])
    ok, detail = deletion_check(b)
    a.state["storage"] = {"b": b, "r": r, "s": "ok" if ok else "failed", "d": detail[:200]}
    a.report(msg="Backup storage: " + detail)


def connect_aws():
    a = Aws()
    try:
        connect_account(a)
    except (Stop, KeyboardInterrupt) as e:
        a.state["msg"] = str(e)[:300] or "The script was stopped."
        a.report("failed")
        raise


def connect_account(a):
    say("Found: AWS account %s. Looking for servers in its Regions…" % a.account)
    found = a.instances()
    linux = [i for i in found if not i["windows"]]
    host = next((i for i in found if P.get("host") and i["id"] == P["host"]["instance"]), None)
    principal = P.get("principal")
    if not host and principal and principal.split(":")[4] == a.account:
        same = [i for i in found if i["profile"] and (role_of(i["profile"]) or {}).get("Arn") == principal]
        host = same[0] if len(same) == 1 else None
    if not host and not principal:
        if not linux:
            raise Stop("OpsX has no AWS identity yet. Run this first in the AWS account where the OpsX server runs.")
        say("\nOn which server does OpsX itself run?")
        host = pick("Number: ", linux, many=False)[0]
    stack_region = (host or {}).get("region") or os.environ.get("AWS_REGION") or "us-east-1"
    old = {p["ParameterKey"]: p["ParameterValue"] for s in (aws(["cloudformation", "describe-stacks", "--stack-name", STACK], stack_region, allow="does not exist") or {}).get("Stacks", []) for p in s.get("Parameters", [])}
    # Connected before: update and repair, without asking what was answered then.
    if old and principal and "--change" not in sys.argv:
        return update_account(a, linux, host, principal, old, stack_region)

    chosen = []
    if linux:
        say("\nWhich Linux servers may OpsX use? It installs its read-only agents there and looks for Splunk.")
        chosen = pick("For example 1,2 or all (Enter = none): ", linux[:40], lambda i: "  <- OpsX runs here" if host and i["id"] == host["id"] else "  (already allowed)" if i["tags"].get("opsx-enroll") == "allowed" else "")[:25]
    a.state["env"] = ask_environment()
    a.state["cost"] = ask("Read costs too? AWS charges about $0.01 per Cost Explorer request; OpsX makes at most 20 a day.", old.get("Cost") == "yes")
    a.state["control"] = bool(chosen) and ask(CONTROL, old.get("Control", "yes") == "yes")
    a.state["change"] = bool(chosen) and ask("Let OpsX change Splunk's configuration files later? Off in OpsX until an admin switches it on, and every change there needs approval.", old.get("Change") == "yes")
    home = (host or {}).get("region") or (chosen or [{}])[0].get("region") or os.environ.get("AWS_REGION") or "us-east-1"
    regions = list(dict.fromkeys([home] + [i["region"] for i in found]))[:10]
    a.state["regions"] = regions
    storage = storage_plan(a, principal, "--change" in sys.argv)

    fixes, plan = ssm_fixes(chosen, host, principal)
    docs = documents(a.state["control"], a.state["change"])
    say("\nThis will create or update in account %s:" % a.account)
    if not principal:
        say("  - on the OpsX server %s: a role%s, and instance metadata set to IMDSv2 only, hop limit 2 (OpsX runs in containers)" % (label(host), " (kept, gets one right: use OpsX's roles)" if host["profile"] else " that may only use OpsX's roles"))
    say("  - IAM roles OpsX may use (stack %s in %s): read-only%s%s%s%s" % (STACK, home, ", cost" if a.state["cost"] else "", ", OpsX's own agents on the servers you chose" if chosen else "", ", Splunk service control" if a.state["control"] else "", ", Splunk configuration changes" if a.state["change"] else ""))
    if chosen:
        say("  - SSM documents %s" % ", ".join(sorted(docs)))
        say("  - the tag opsx-enroll=allowed on %s" % ", ".join(i["name"] or i["id"] for i in chosen))
    uploads = [i for i in chosen if i["state"] == "running" and upload_need(host, i) == "open"]
    if uploads:
        say("  - let %s send backup packages to OpsX: TCP %d on the OpsX server, from their security groups only (upload-only port)" % (", ".join(i["name"] or i["id"] for i in uploads), P["upload"]))
    for x in plan + (storage["todo"] if storage else []):
        say("  - " + x)
    if not ask("Continue?"):
        raise Stop("Nothing was changed.")

    if not principal:
        if host["profile"]:
            principal = role_of(host["profile"])["Arn"]
        else:
            principal = ensure_profile("OpsX-Server-" + TAG, [])
            attach_profile(host, "OpsX-Server-" + TAG)
        aws(["ec2", "modify-instance-metadata-options", "--instance-id", host["id"], "--http-tokens", "required", "--http-put-response-hop-limit", "2"], host["region"])
    say("OpsX's role: " + principal)
    deploy_stack(home, principal, Cost=a.state["cost"], Control=a.state["control"], Change=a.state["change"])
    roles = "arn:aws:iam::%s:role/OpsX-*-%s" % (a.account, TAG)
    if principal.split(":")[4] == a.account:
        aws(["iam", "put-role-policy", "--role-name", principal.split("/")[-1], "--policy-name", "OpsXAssume-" + TAG, "--policy-document",
             json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": roles}]})])
    a.report_region = home
    a.report("configuring", "The account is open to OpsX; OpsX connects it now." if not chosen else "The account is open to OpsX. Preparing the servers…")
    if principal.split(":")[4] != a.account:
        say("\nOpsX runs in another AWS account (%s). Two things are left:" % principal.split(":")[4])
        say("  1. There, allow its role %s the action sts:AssumeRole on %s" % (principal.split("/")[-1], roles))
        say("  2. Paste this line into OpsX:\n\n%s\n" % code({"kind": "aws", "account": a.account, "region": home}))

    if chosen:
        for r in sorted({i["region"] for i in chosen}):
            for name, content in sorted(docs.items()):
                say("  %s in %s: %s" % (name, r, ensure_document(r, name, content)))
        for i in uploads:
            open_upload(host, i)
        serve(a, chosen, fixes, host)
    if storage:
        apply_storage(a, storage, principal)
    a.report("done", "Done. Go back to OpsX: it verifies everything by itself.")


def ssm_fixes(chosen, host, principal):
    """What each chosen server still needs for AWS Systems Manager (no port is opened for it): (fixes, what to say)."""
    up = {r: online(r) for r in {i["region"] for i in chosen}}
    fixes, plan = [], []
    for i in chosen:
        if i["id"] in up[i["region"]]:
            continue
        if i["state"] != "running":
            plan.append("%s is stopped: start it and run this again" % label(i))
        elif not i["profile"] and not (host and i["id"] == host["id"] and not principal):
            fixes.append((i, None))
            plan.append("Attach a role to %s with AWS's policy AmazonSSMManagedInstanceCore (role OpsX-Managed-%s)" % (label(i), TAG))
        else:
            role = role_of(i["profile"])["RoleName"] if i["profile"] else "OpsX-Server-" + TAG
            fixes.append((i, role))
            plan.append("Add AWS's policy AmazonSSMManagedInstanceCore to the role %s of %s" % (role, label(i)))
    return fixes, plan


def serve(a, chosen, fixes, host, decide=None):
    """Tags, Systems Manager, then Splunk on each server. `decide` (an update) says per server whether a Splunk sign-in and a
    port rule are needed, so nothing is asked again; without it each is asked here."""
    for i in chosen:
        if i["tags"].get("opsx-enroll") != "allowed":
            aws(["ec2", "create-tags", "--resources", i["id"], "--tags", "Key=opsx-enroll,Value=allowed"], i["region"])
    for i, role in fixes:
        if role:
            aws(["iam", "attach-role-policy", "--role-name", role, "--policy-arn", SSM_POLICY])
        else:
            ensure_profile("OpsX-Managed-" + TAG, [SSM_POLICY])
            attach_profile(i, "OpsX-Managed-" + TAG)
    rows = {i["id"]: {"i": i["id"], "r": i["region"], "n": i["name"][:40], "ip": i["ip"], "s": "waiting", "d": ""} for i in chosen}
    a.state["servers"] = list(rows.values())
    waiting = [i for i in chosen if i["state"] == "running"]
    for i in chosen:
        if i["state"] != "running":
            rows[i["id"]].update(s="skipped", d="stopped")
    if fixes:
        a.report(msg="Waiting until AWS Systems Manager sees every server (up to 10 minutes after a role change)…")
    deadline = time.time() + P.get("wait", 600)
    while waiting:
        for r in {i["region"] for i in waiting}:
            seen = online(r)
            for i in [x for x in waiting if x["region"] == r and x["id"] in seen]:
                waiting.remove(i)
                rows[i["id"]]["s"] = "ready"
                a.report(msg="%s is reachable." % label(i))
        if waiting and time.time() > deadline:
            for i in waiting:
                rows[i["id"]].update(s="ready", d="not in Systems Manager yet")
            a.report(msg="Not reachable yet: %s. OpsX goes on with it by itself once AWS sees it; restarting the server makes that quicker." % ", ".join(label(i) for i in waiting))
            break
        if waiting:
            time.sleep(P.get("poll", 2) * 5)
    plugin = None
    for i in [x for x in chosen if rows[x["id"]]["s"] == "ready" and x not in waiting]:
        ok, out, err = send(i, "OpsX-Install-Splunk", "check")
        if not ok:
            a.report(msg="%s didn't answer: %s" % (label(i), err.strip()[:200]))
        elif "splunk=yes" in out:
            d = (decide or {}).get(i["id"])
            a.report("connecting", "Splunk found on %s." % label(i))
            if d is None or d["link"]:
                plugin = session_plugin() if plugin is None else plugin
            link_splunk(a, i, rows[i["id"]], plugin, None if d is None else d["link"])
            open_port(host, i, decided=None if d is None else d["port"])


def stack_state(region, principal, on):
    """same, differs or missing: the roles' template and answers compared with this OpsX's."""
    st = (aws(["cloudformation", "describe-stacks", "--stack-name", STACK], region, allow="does not exist") or {}).get("Stacks", [])
    if not st:
        return "missing"
    have = {p["ParameterKey"]: p["ParameterValue"] for p in st[0].get("Parameters", [])}
    want = dict({k: "yes" if v else "no" for k, v in on.items()}, Principal=principal)
    body = (aws(["cloudformation", "get-template", "--stack-name", STACK], region) or {}).get("TemplateBody")
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            body = None
    ok = st[0].get("StackStatus", "").endswith("_COMPLETE") and "ROLLBACK" not in st[0].get("StackStatus", "")
    return "same" if ok and body == template() and all(have.get(k) == v for k, v in want.items()) else "differs"


def assume_policy(account, principal):
    """The right OpsX's own role needs to use its roles here, when it lives in this account (else None)."""
    if principal.split(":")[4] != account:
        return None
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::%s:role/OpsX-*-%s" % (account, TAG)}]}


def agents_on(i, names):
    """What each OpsX installer reports on a server: {name: have} (None = not installed, "?" = no answer)."""
    out = {}
    for n in names:
        ok, text, _ = send(i, n, "check")
        m = re.search(r"(?m)^OPSXINSTALL1 \S+ have=(\S+) want=\S+$", text) if ok else None
        out[n] = (None if m.group(1) == "none" else m.group(1)) if m else "?"
        if n == "OpsX-Install-Splunk":
            out["splunk"] = "splunk=yes" in text
            out["linked"] = "OPSXLINK1." in text
    return out


def update_account(a, linux, host, principal, old, home):
    """An account OpsX connected before: compare roles, documents, servers, agents and Splunk with this OpsX version,
    show only what differs, ask once, apply, and let OpsX verify. The earlier answers stay; --change asks them again."""
    env = (P.get("envs") or {}).get(a.account)
    say("OpsX knows this account already%s. Comparing it with this OpsX version…" % (" (environment %s)" % env if env else ""))
    if not env:
        env = ask_environment()
    on = {"Cost": old.get("Cost") == "yes", "Control": old.get("Control") == "yes", "Change": old.get("Change") == "yes"}
    chosen = [i for i in linux if i["tags"].get("opsx-enroll") == "allowed"][:25]
    others = [i for i in linux if i not in chosen and not (host and i["id"] == host["id"])]
    regions = list(dict.fromkeys([home] + [i["region"] for i in linux]))[:10]
    a.state.update(env=env, cost=on["Cost"], control=on["Control"], change=on["Change"], regions=regions)
    docs = documents(on["Control"], on["Change"])
    todo, fine = [], []

    stack = stack_state(home, principal, on)
    (fine.append("IAM roles") if stack == "same" else todo.append("IAM roles (stack %s in %s): %s → update to this OpsX version" % (STACK, home, "missing" if stack == "missing" else "older")))
    policy = assume_policy(a.account, principal)
    role = principal.split("/")[-1]
    policy_todo = False
    if policy:
        have = (aws(["iam", "get-role-policy", "--role-name", role, "--policy-name", "OpsXAssume-" + TAG], allow="NoSuchEntity") or {}).get("PolicyDocument")
        if isinstance(have, str):
            have = json.loads(urllib.parse.unquote(have))
        if have == policy:
            fine.append("OpsX's right to use its roles")
        else:
            todo.append("Let OpsX's role %s use its roles here (missing or changed)" % role)
            policy_todo = True
    doc_todo = {}
    for r in sorted({i["region"] for i in chosen}):
        for n, c in sorted(docs.items()):
            st = doc_state(r, n, c)
            if st == "foreign":
                raise foreign(n, r)
            if st != "same":
                doc_todo.setdefault(r, []).append((n, st))
    if doc_todo:
        for r, items in sorted(doc_todo.items()):
            todo.append("SSM documents in %s: %s" % (r, ", ".join("%s (%s)" % (n, "new" if st == "missing" else "newer version") for n, st in items)))
    elif chosen:
        fine.append("SSM documents")
    fixes, plan = ssm_fixes(chosen, host, principal)
    todo += plan

    # Each reachable server: its agents' versions and its Splunk.
    up = {r: online(r) for r in {i["region"] for i in chosen}}
    reachable = [i for i in chosen if i["state"] == "running" and i["id"] in up[i["region"]]]
    known = {x[0]: x for x in P.get("servers", []) if x and x[0]}
    names = ["OpsX-Install-Recovery", "OpsX-Install-Files", "OpsX-Install-Splunk"]
    have_docs = {r: {n for n in names if doc_state(r, n, docs[n]) != "missing"} for r in {i["region"] for i in reachable}}
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        seen = dict(zip([i["id"] for i in reachable], pool.map(lambda i: agents_on(i, [n for n in names if n in have_docs[i["region"]]]), reachable)))
    decide = {}
    for i in reachable:
        got = seen[i["id"]]
        old_agents = [LABELS[n] for n in names if n in got and got[n] != installer_version(n) and (n != "OpsX-Install-Splunk" or got.get("splunk"))]
        if old_agents:
            todo.append("%s: %s not current → OpsX installs this version after the documents above" % (label(i), ", ".join(old_agents)))
        if got.get("splunk"):
            ok = bool(known.get(i["id"]) and known[i["id"]][3] & 2)
            d = {"link": not (got.get("linked") and ok), "port": port_need(host, i) == "open"}
            decide[i["id"]] = d
            if d["link"]:
                todo.append("%s: Splunk %s → sign in once as a Splunk admin (a new read-only token)" % (label(i), "connection fails in OpsX" if got.get("linked") else "isn't linked to OpsX"))
            if d["port"]:
                todo.append("%s: allow TCP 8089 from the OpsX server's security group only" % label(i))
    uploads = [i for i in chosen if i["state"] == "running" and upload_need(host, i) == "open"]
    for i in uploads:
        todo.append("%s: may send backup packages to OpsX (TCP %d on the OpsX server, from its security group only)" % (label(i), P["upload"]))
    if reachable and not any(t.startswith(label(i)) for t in todo for i in reachable):
        fine.append("agents and Splunk on %s" % ", ".join(i["name"] or i["id"] for i in reachable))
    storage = storage_plan(a, principal, False)
    if storage:
        todo += storage["todo"]
        fine += storage["fine"]

    if fine:
        say("Up to date: %s." % ", ".join(fine))
    if others:
        say("Not connected: %d other Linux server(s). To add some, run: python3 ~/opsx-connect/connect.py --change" % len(others))
    if todo:
        say("\nTo change in account %s:" % a.account)
        for t in todo:
            say("  - " + t)
        if not ask("Apply these changes?", True):
            raise Stop("Nothing was changed.")
    else:
        say("\nNothing needs changing. OpsX checks the whole connection again now.")

    if stack != "same":
        deploy_stack(home, principal, **on)
    if policy_todo:
        aws(["iam", "put-role-policy", "--role-name", role, "--policy-name", "OpsXAssume-" + TAG, "--policy-document", json.dumps(policy)])
    a.report_region = home
    a.report("configuring", "Updating what changed…" if todo else "Checking again…")
    for r, items in sorted(doc_todo.items()):
        for n, _ in items:
            say("  %s in %s: %s" % (n, r, ensure_document(r, n, docs[n])))
    for i in uploads:
        open_upload(host, i)
    if chosen:
        serve(a, chosen, fixes, host, decide)
    if storage:
        apply_storage(a, storage, principal)
    a.report("done", "Done. Go back to OpsX: it checks everything again by itself.")


def remove_aws():
    a = Aws()
    if not ask("Remove OpsX's roles and documents from account %s?" % a.account):
        raise Stop("Nothing was changed.")
    regions = [r["RegionName"] for r in aws(["ec2", "describe-regions"], os.environ.get("AWS_REGION") or "us-east-1")["Regions"]]
    for r in regions:
        for d in SERVER_DOCS + CONTROL_DOCS + CHANGE_DOCS + list(BUNDLES):
            if mine(r, d):
                aws(["ssm", "delete-document", "--name", d], r)
                say("  removed %s (%s)" % (d, r))
        if aws(["cloudformation", "describe-stacks", "--stack-name", STACK], r, allow="does not exist"):
            aws(["cloudformation", "delete-stack", "--stack-name", STACK], r)
            aws(["ssm", "delete-parameter", "--name", REPORT], r, allow="ParameterNotFound")
            say("  removing the roles (stack %s in %s)" % (STACK, r))
        st = backup_stack(r)
        if st:
            b = {p["ParameterKey"]: p["ParameterValue"] for p in st.get("Parameters", [])}.get("Bucket", "?")
            if ask("Also remove the backup storage roles and bucket policy (stack %s in %s)? The backups in bucket %s stay, but nothing protects them from deletion any more." % (BACKUP_STACK, r, b)):
                aws(["cloudformation", "delete-stack", "--stack-name", BACKUP_STACK], r)
                say("  removing the backup storage roles (stack %s in %s); bucket %s and its backups are kept" % (BACKUP_STACK, r, b))
    say("Done. Kept on purpose: agents on servers (each has its own --uninstall), the tag opsx-enroll, security group rules, and the roles OpsX-Server-%s and OpsX-Managed-%s if they're attached to servers." % (TAG, TAG))


# ---- A Linux server ----------------------------------------------------------------------------------------------------

def code(v):
    """The one line to paste back, for places OpsX can't look into by itself. The Splunk part inside is encrypted for OpsX."""
    body = base64.urlsafe_b64encode(gzip.compress(json.dumps(dict(v, s=SESSION)).encode())).decode().rstrip("=")
    return "OPSXHOST1.%s.%s" % (body, signed(body))


def run(cmd):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def ec2_identity():
    try:
        q = urllib.request.Request("http://169.254.169.254/latest/api/token", method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
        t = urllib.request.urlopen(q, timeout=1).read().decode()
        q = urllib.request.Request("http://169.254.169.254/latest/dynamic/instance-identity/document", headers={"X-aws-ec2-metadata-token": t})
        d = json.loads(urllib.request.urlopen(q, timeout=1).read().decode())
        return {"instance": d["instanceId"], "region": d["region"], "account": d["accountId"]}
    except (OSError, ValueError, KeyError):
        return None


def has_splunk():
    return os.access("/opt/splunk/bin/splunk", os.X_OK) or bool(re.search(r"(?im)^splunkd?\.service", run(["systemctl", "list-unit-files", "--type=service", "--no-legend"]))) or "splunk" in run(["docker", "ps", "--format", "{{.Image}}"]).lower()


def host_keys():
    out = []
    for f in sorted(glob.glob("/etc/ssh/ssh_host_*_key.pub")):
        parts = pathlib.Path(f).read_text().split()
        if len(parts) >= 2:
            out.append("SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(parts[1])).digest()).decode().rstrip("="))
    return out


def connect_server():
    if os.geteuid() != 0:
        if not shutil.which("sudo"):
            raise Stop("This needs root. Sign in as root and run the command again.")
        say("This needs root; sudo may ask for your password.")
        os.execvp("sudo", ["sudo", sys.executable, str(HERE / "connect.py")] + sys.argv[1:])
    release = dict(x.split("=", 1) for x in pathlib.Path("/etc/os-release").read_text().splitlines() if "=" in x) if os.path.exists("/etc/os-release") else {}
    osname = release.get("PRETTY_NAME", "Linux").strip('"')
    ec2 = ec2_identity()
    splunk = has_splunk()
    via_aws = bool(ec2 and ec2["account"] in P.get("known", []))
    say("Found: %s (%s%s). Splunk Enterprise: %s." % (socket.gethostname(), osname, ", AWS EC2 %s" % ec2["instance"] if ec2 else "", "yes" if splunk else "not found"))
    port = re.search(r"(?m)^port (\d+)", run(["/usr/sbin/sshd", "-T"]))
    known = known_server(ec2, host_keys())
    if known and "--change" not in sys.argv:
        return update_server(known, splunk, via_aws, ec2, osname, port)
    if ec2 and not via_aws:
        say("\nThis is a server in AWS account %s. Paste this same command in AWS CloudShell instead: it connects this account and all its" % ec2["account"])
        say("servers in one run, opens no SSH, opens Splunk's port for OpsX when you say yes, and there is no line to copy back.")
        if not ask("Connect only this server, over SSH, anyway?"):
            raise Stop("Nothing was changed. Open AWS CloudShell, signed in as an administrator, and paste the command there.")
    say("\nThis will, on this server:")
    say("  - install OpsX's read-only agents: discovery%s and files (users opsx-recover, opsx-fsread)" % (", Splunk configuration" if splunk else ""))
    if not via_aws:
        say("  - let OpsX in over SSH (port %s) with a key that can only run those agents" % (port.group(1) if port else "22"))
    if splunk:
        say("  - create a read-only Splunk user for OpsX, after you sign in to Splunk here as its admin")
        if not via_aws:
            say("  - let that SSH key reach Splunk's management port on this server itself, so the port needn't be opened on the network")
    if not ask("Continue?"):
        raise Stop("Nothing was changed.")
    env = ask_environment()
    control = splunk and ask(CONTROL, True)
    names = ["OpsX-Install-Recovery", "OpsX-Install-Files"] + (["OpsX-Install-Splunk"] if splunk else [])
    splunk = install_local(names, via_aws, True, control) and splunk
    link = sign_in() if splunk else None
    give_line(osname, port, ec2, {"splunk": link, "hasSplunk": splunk, "control": bool(control and splunk), "env": env})


def install_local(names, via_aws, key, control):
    """Runs OpsX's installers on this server. `key`: put this run's SSH key in place (else the keys there stay as they
    are). Returns False when only the Splunk tools failed (the rest is needed and stops the script)."""
    ssh = ["--ssh-key", P["ssh"]] if key and not via_aws else []
    ok = True
    for name in names:
        extra = {"OpsX-Install-Recovery": ssh + REC_ARGS, "OpsX-Install-Files": ssh}.get(name, ["--config-ssh-key", P["ssh"]] if ssh else [])
        files = BUNDLES[name][0]
        with tempfile.TemporaryDirectory() as d:
            for n, f in files.items():
                pathlib.Path(d, n).write_bytes(agent(f))
            args = ["bash", d + "/install.sh"] + extra
            if name == "OpsX-Install-Files":
                args += [x for g in ("adm", "splunk") if run(["getent", "group", g]) for x in ("--group", g)]
            if name == "OpsX-Install-Splunk":
                args.append("--config")
                if ssh:
                    args += (["--ssh-key", P["ssh"]] if control else []) + ["--config-forward", run([sys.executable, "-I", d + "/splunklink.py", "port"]).strip() or "8089"]
                os.makedirs("/usr/local/lib/opsx", 0o755, True)
                shutil.copy(d + "/splunklink.py", "/usr/local/lib/opsx/splunklink.py")
            r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            if r.returncode:
                say(r.stdout)
                if name != "OpsX-Install-Splunk":
                    raise Stop("%s wasn't installed; the reason is above." % name)
                ok = False
            else:
                say("  %s: installed and checked" % LABELS[name])
    return ok


def sign_in():
    say("\nSplunk: sign in with a Splunk admin. It's used here only and never sent to OpsX.")
    if subprocess.call([sys.executable, "-I", "/usr/local/lib/opsx/splunklink.py", SESSION, PUB]) == 0:
        return pathlib.Path(LINK_FILE).read_text().strip()
    return None


def give_line(osname, port, ec2, extra):
    ips = run(["hostname", "-I"]).split()[:6]
    line = code(dict({"kind": "server", "name": socket.gethostname()[:100], "os": osname[:80], "ips": ips, "port": int(port.group(1)) if port else 22, "keys": host_keys(), "ec2": ec2}, **extra))
    say("\nDone here. Give OpsX this one line: on its page press Ctrl+V, or click Paste the line.\n\n%s\n" % line)
    try:  # OSC 52: terminals that allow it (Windows Terminal, iTerm2, kitty) put the line on your clipboard
        with open("/dev/tty", "w") as tty:
            tty.write("\033]52;c;%s\a" % base64.b64encode(line.encode()).decode())
        say("Many terminals have copied it already. If Ctrl+V does nothing in OpsX, select the line above and copy it.")
    except OSError:
        pass


# ---- A server OpsX connected before: update and repair ------------------------------------------------------------------

def known_server(ec2, keys):
    """This server as OpsX knows it (the command's `servers`): by its EC2 instance, else by one of its SSH host keys."""
    fps = {k[7:23] for k in keys}
    for x in P.get("servers", []):
        if (ec2 and x[0] == ec2["instance"]) or fps & set(x[1]):
            return {"env": ENVS.get(x[2], "production"), "control": bool(x[3] & 1), "splunkOk": bool(x[3] & 2), "ssh": bool(x[3] & 4), "splunk": bool(x[3] & 8), "sshKey": x[4] if len(x) > 4 else None}
    return None


def key_fp(blob_b64):
    return base64.b64encode(hashlib.sha256(base64.b64decode(blob_b64)).digest()).decode()[:16]


def authorized_fps(user):
    """Fingerprints (16 characters) of the keys that may sign in as this user."""
    try:
        text = pathlib.Path(pwd.getpwnam(user).pw_dir, ".ssh", "authorized_keys").read_text()
    except (KeyError, OSError):
        return set()
    out = set()
    for line in text.splitlines():
        m = re.search(r"(?:^|\s)(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256) ([A-Za-z0-9+/=]+)", line)
        if m:
            try:
                out.add(key_fp(m.group(1)))
            except ValueError:
                pass
    return out


def version_of(data):
    m = re.search(rb'(?m)^VERSION = "([^"]+)"', data)
    return m.group(1).decode() if m else None


def conf_line(path, key):
    try:
        return next((l.split("=", 1)[1].strip() for l in pathlib.Path(path).read_text().splitlines() if l.startswith(key + "=")), "")
    except OSError:
        return ""


def installed_state(name):
    """missing, outdated (a file differs from this bundle), settings (the recovery agent's signing key or stores) or ok."""
    files = INSTALLED[name]
    if not os.path.exists(next(iter(files.values()))):
        return "missing"
    for n, path in files.items():
        try:
            if sha(pathlib.Path(path).read_bytes()) != sha(agent(BUNDLES[name][0][n])):
                return "outdated"
        except OSError:
            return "outdated"
    if name == "OpsX-Install-Recovery":
        stores = set(filter(None, conf_line(RECOVERY_CONF, "STORES").split(",")))
        want = [REC_ARGS[i + 1] for i, x in enumerate(REC_ARGS) if x == "--store"]
        if (P.get("sign") and "--signing-key" in REC_ARGS and conf_line(RECOVERY_CONF, "SIGNING_KEY") != P["sign"]) or not set(want) <= stores:
            return "settings"
    return "ok"


def change_text(name):
    py = next((n for n in INSTALLED[name] if n.endswith(".py") and n != "splunklink.py"), None)
    old = new = None
    if py:
        try:
            old = version_of(pathlib.Path(INSTALLED[name][py]).read_bytes())
        except OSError:
            pass
        new = version_of(agent(BUNDLES[name][0][py]))
    return "%s → %s" % (old, new) if old and new and old != new else "older files → this version"


def upload_reachable():
    """None: OpsX has no upload address. Else whether its upload-only port answers from this server (TCP, 3 seconds)."""
    m = re.match(r"^https?://([A-Za-z0-9.\-]+):(\d+)$", P.get("uploadUrl") or "")
    if not m:
        return None
    try:
        socket.create_connection((m.group(1), int(m.group(2))), 3).close()
        return True
    except OSError:
        return False


def update_server(known, splunk, via_aws, ec2, osname, port):
    """This server is connected to OpsX already: compare what is installed with this OpsX's bundle, change only what
    differs, ask once, apply, and check again. Earlier answers stay (--change asks them again). The SSH key and the Splunk
    token stay unless they don't work: a new SSH key only when OpsX's key isn't here or a new Splunk sign-in needs it."""
    control = known["control"] and splunk
    say("OpsX knows this server already (environment %s%s). Comparing it with this OpsX version…" % (known["env"], ", service control on" if control else ""))
    names = ["OpsX-Install-Recovery", "OpsX-Install-Files"] + (["OpsX-Install-Splunk"] if splunk else [])
    users = [u for n in names for u in SSH_USERS[n]] + (["opsx-splunkctl"] if control else [])
    # OpsX's own check of its Splunk connection decides; a connection made by hand has no link file here and still works.
    relink = splunk and not known["splunkOk"]
    have_key = not via_aws and bool(known["sshKey"]) and all(known["sshKey"] in authorized_fps(u) for u in users)
    new_key = not via_aws and (not have_key or relink)
    todo, fine = [], []
    for n in names:
        st = installed_state(n)
        if st == "missing":
            todo.append((n, "%s: not installed → install" % LABELS[n]))
        elif st == "outdated":
            todo.append((n, "%s: %s" % (LABELS[n], change_text(n))))
        elif st == "settings":
            todo.append((n, "%s: OpsX's signing key or backup stores changed → update its settings" % LABELS[n]))
        else:
            fine.append(LABELS[n])
    if not via_aws:
        if new_key:
            todo.append((None, "SSH access for OpsX: %s → this run's key replaces it; OpsX switches to it" % ("a new Splunk sign-in needs it" if have_key else "OpsX's key isn't on this server")))
        else:
            fine.append("SSH access (OpsX's key stays)")
    if splunk and relink:
        todo.append((None, "Splunk: %s → sign in once as a Splunk admin (a new read-only token)" % ("OpsX's connection to it fails" if known["splunk"] else "not linked to OpsX yet")))
    elif splunk:
        fine.append("Splunk sign-in (OpsX's connection works)")
    if fine:
        say("Up to date: %s." % ", ".join(fine))
    if todo:
        say("\nTo change on this server:")
        for _, t in todo:
            say("  - " + t)
        if not ask("Apply these changes?", True):
            raise Stop("Nothing was changed.")
        # A new SSH key goes to every OpsX user here at once: OpsX uses one key per server.
        run_names = names if new_key else [n for n, _ in todo if n in BUNDLES]
        splunk = install_local(run_names, via_aws, new_key, control) and splunk
    else:
        say("\nNothing needs changing here.")
    link = sign_in() if splunk and relink else None
    # Checked again: every agent current, and OpsX's key (old or new) where OpsX signs in.
    want_fp = key_fp(P["ssh"].split()[1]) if new_key else known["sshKey"]
    bad = [LABELS[n] for n in names if installed_state(n) != "ok"] + (["SSH access"] if not via_aws and not all(want_fp in authorized_fps(u) for u in users) else [])
    say("Checked: %s." % ("everything is current" if not bad else "still not right: " + ", ".join(bad)))
    up = upload_reachable()
    if up is False:
        say("OpsX's upload address (%s) doesn't answer from here: exports can only be kept on this server. In AWS CloudShell, run the command to allow it." % P.get("uploadUrl"))
    give_line(osname, port, ec2, {"splunk": link, "hasSplunk": splunk, "control": bool(control), "env": known["env"], "update": True, "sshKept": not via_aws and not new_key})
    if not todo:
        say("Pasting it is optional: OpsX then checks the whole connection again.")


# ---- Where does it run? --------------------------------------------------------------------------------------------------

def where():
    e = os.environ
    if "--aws" in sys.argv or "CloudShell" in e.get("AWS_EXECUTION_ENV", "") or os.path.isdir("/home/cloudshell-user"):
        return "aws"
    if e.get("ACC_CLOUD") or "cloud-shell" in e.get("AZUREPS_HOST_ENVIRONMENT", ""):
        return "Azure Cloud Shell"
    if e.get("CLOUD_SHELL") == "true" or e.get("DEVSHELL_PROJECT_ID"):
        return "Google Cloud Shell"
    return "server" if sys.platform.startswith("linux") else sys.platform


def review():
    out = pathlib.Path("opsx-review")
    out.mkdir(exist_ok=True)
    (out / "opsx-iam.json").write_text(json.dumps(template(), indent=1))
    (out / "opsx-backup-storage.yaml").write_text(pathlib.Path(backup_template_path()).read_text())
    (out / "opsx-backup-lifecycle.json").write_text(json.dumps({"Rules": BACKUP_RULES}, indent=1))
    for n, c in documents(True, True).items():
        (out / (n + ".json")).write_text(c)
    say("Written to ./opsx-review; this script and the agents are in %s. Nothing was changed." % HERE)


def main():
    place = where()
    try:
        # Removing and reviewing work any time: they only delete or show what OpsX made, with the person's own rights.
        if time.time() > P["exp"] and not {"--review", "--remove"} & set(sys.argv):
            raise Stop("This command expired; nothing was changed. Copy a new one on the OpsX page and run that.")
        if "--review" in sys.argv:
            review()
        elif place == "aws":
            remove_aws() if "--remove" in sys.argv else connect_aws()
        elif place == "server":
            if "--remove" in sys.argv:
                raise Stop("On a server, use the command OpsX shows after Disconnect environment. Nothing was changed.")
            connect_server()
        else:
            raise Stop("This is %s. OpsX can't connect that yet; nothing was changed. Run the command in AWS CloudShell or on a Linux server." % place)
    except (Stop, KeyboardInterrupt) as e:
        say("\nStopped: %s" % (e if isinstance(e, Stop) else "you pressed Ctrl+C. Run the command again to go on; it continues where it was."))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
