# OpsX recovery agent helper (ADR-0016). Started by /usr/local/bin/opsx-recover as root, with the system Python in
# isolated mode:  python3 -I recover.py <verb> <base64url-json>
# Verbs: info | discover | inventory (read-only) · prepare | start | status | cancel | cleanup | renew (backups to S3).
# Discovery is READ-ONLY: it lists what is installed and where, measures sizes and reports what it couldn't read.
# Backups run only a plan signed by OpsX (Ed25519, key in recovery.conf) and go with Restic (encrypted) straight to the
# S3 bucket recovery.conf allows. Secrets in a plan (the S3 session, the repository password) are encrypted to this
# server's own key, so they never appear in plain text in the command channel. No verb ever returns file content to
# OpsX: names, paths, sizes, hashes and status only.
# Output: one line "OPSXRC1 <base64(zlib(json))>". Exit: 0 answered, 2 refused, 3 not set up, 4 failed.
# Python 3.6+, standard library only (runs on the servers' own Python, like the file reader).
import base64
import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import zlib

VERSION = "0.7.0"
MARK = "OPSXRC1 "
BUDGET = 22000  # characters; SSM keeps 24,000 of stdout
PAGE_BYTES = 11000  # compressed inventory bytes per "inventory" answer
CONF = "/etc/opsx/recovery.conf"
STATE = "/var/lib/opsx-recover"
if os.environ.get("OPSX_RECOVER_TEST") == "1":  # local tests only; the wrapper starts Python with an empty environment
    CONF = os.environ.get("OPSX_RECOVER_CONF", CONF)
    STATE = os.environ.get("OPSX_RECOVER_STATE", STATE)
ALWAYS_DENY = ["/proc", "/sys", "/dev", "/run"]
# STAGING_MAX and KEYS_DIR are no longer used (package exports and restores were retired); still accepted in older files.
CONF_KEYS = {"ROOTS", "DENY", "STAGING_MAX", "RATE_LIMIT", "STORES", "SIGNING_KEY", "KEYS_DIR", "S3_ENDPOINT"}
START = time.time()
DEADLINE = START + 240  # the wrapper stops everything at 290 s
SIZE_DEADLINE = START + 210
RUN_ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C"}
REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "f2fs", "jfs", "reiserfs", "nfs", "nfs4", "cifs", "smb3", "ceph",
           "glusterfs", "fuse.sshfs", "ntfs", "ntfs3", "exfat"}
NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "ceph", "glusterfs", "fuse.sshfs"}

UNREADABLE = []  # [{what, why}]: everything discovery couldn't see, said plainly


def note(what, why):
    UNREADABLE.append({"what": what, "why": str(why)[:300]})


# ---- Output --------------------------------------------------------------------------------------------------------

def encode(obj):
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode("utf-8")
    return MARK + base64.b64encode(zlib.compress(raw, 9)).decode("ascii")


def out(obj, code=0):
    sys.stdout.write(encode(obj) + "\n")
    sys.stdout.flush()
    sys.exit(code)


def fail(message, code="failed"):
    out({"error": message, "code": code}, 2 if code == "refused" else 4)


# ---- Settings (/etc/opsx/recovery.conf, root-owned; it wins over anything OpsX asks) ------------------------------

def read_conf():
    conf = {"ROOTS": ["/"], "DENY": []}
    try:
        st = os.stat(CONF)
    except OSError:
        out({"error": "%s is missing; run the installer" % CONF, "code": "not_set_up"}, 3)
    if os.environ.get("OPSX_RECOVER_TEST") != "1" and (st.st_uid != 0 or st.st_mode & 0o022):
        out({"error": "%s must be owned by root and not writable by others" % CONF, "code": "not_set_up"}, 3)
    with open(CONF, "r", encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                out({"error": "%s line %d isn't KEY=VALUE" % (CONF, n), "code": "not_set_up"}, 3)
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if k not in CONF_KEYS:
                out({"error": "%s line %d: unknown key %s" % (CONF, n, k), "code": "not_set_up"}, 3)
            if k in ("ROOTS", "DENY"):
                paths = [os.path.normpath(p) for p in v.split(":") if p]
                if any(not p.startswith("/") for p in paths):
                    out({"error": "%s: %s takes absolute paths separated by ':'" % (CONF, k), "code": "not_set_up"}, 3)
                conf[k] = paths
            else:
                conf[k] = v
    conf["ROOTS"] = conf["ROOTS"] or ["/"]
    conf["DENY"] = sorted(set(conf["DENY"]) | set(ALWAYS_DENY))
    return conf


def under(p, base):
    return base == "/" or p == base or p.startswith(base + "/")


# ---- Running read-only commands (never through a shell) -----------------------------------------------------------

def run(argv, timeout=20, as_user=None, env_extra=None):
    """(returncode, stdout) or (None, why). Never a shell; an optional user to run as (root only)."""
    exe = shutil.which(argv[0], path=RUN_ENV["PATH"]) if not argv[0].startswith("/") else argv[0]
    if not exe or not os.access(exe, os.X_OK):
        return None, "not installed"
    left = DEADLINE - time.time()
    if left < 3:
        return None, "skipped: discovery time limit reached"
    pre = None
    if as_user and as_user != pwd.getpwuid(os.geteuid()).pw_name:
        if os.geteuid() != 0:
            return None, "needs root to run as %s" % as_user
        pw = pwd.getpwnam(as_user)

        def pre():
            os.setgroups(os.getgrouplist(pw.pw_name, pw.pw_gid))
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
    env = dict(RUN_ENV, **(env_extra or {}))
    if as_user:
        env["HOME"] = pwd.getpwnam(as_user).pw_dir
    try:
        p = subprocess.run([exe] + list(argv[1:]), stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                           timeout=min(timeout, left), preexec_fn=pre, env=env, cwd="/")
    except subprocess.TimeoutExpired:
        return None, "timed out after %ds" % int(min(timeout, left))
    except OSError as e:
        return None, str(e)
    if p.returncode != 0 and not p.stdout:
        return p.returncode, p.stderr.decode("utf-8", "replace")
    return p.returncode, p.stdout.decode("utf-8", "replace")


def read_text(path, limit=200000):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None


def kv_file(path):
    """KEY=VALUE files (os-release, splunk.version, splunk-launch.conf). Values only, never secrets."""
    d = {}
    for line in (read_text(path) or "").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"').strip("'")
    return d


def user_of(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def group_of(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


# ---- Host --------------------------------------------------------------------------------------------------------

def host_facts():
    osr = kv_file("/etc/os-release")
    like = (osr.get("ID", "") + " " + osr.get("ID_LIKE", "")).lower()
    family = "debian" if re.search(r"debian|ubuntu", like) else "rhel" if re.search(r"rhel|fedora|centos", like) else "suse" if "suse" in like else "other"
    u = os.uname()
    mem = 0
    for line in (read_text("/proc/meminfo") or "").splitlines():
        if line.startswith("MemTotal:"):
            mem = int(line.split()[1]) * 1024
    tz = (read_text("/etc/timezone") or "").strip()
    if not tz:
        try:
            tz = os.readlink("/etc/localtime").split("zoneinfo/")[-1]
        except OSError:
            tz = None
    try:
        uptime = int(float((read_text("/proc/uptime") or "0").split()[0]))
    except (ValueError, IndexError):
        uptime = None
    rc, virt = run(["systemd-detect-virt"], 5)
    return {
        "hostname": socket.gethostname(),
        "os": {"id": osr.get("ID"), "version": osr.get("VERSION_ID"), "pretty": osr.get("PRETTY_NAME"), "family": family},
        "kernel": u.release,
        "arch": u.machine,
        "cpus": os.cpu_count(),
        "memoryBytes": mem,
        "timezone": tz,
        "uptimeSeconds": uptime,
        "virtualization": virt.strip() if rc == 0 else ("none" if rc == 1 else None),
        "provider": provider(),
        "python": "%d.%d.%d" % sys.version_info[:3],
    }


def provider():
    """Where the server runs, from local DMI facts only (no network call). Evidence is kept with the guess."""
    dmi = {}
    for k in ("sys_vendor", "product_name", "bios_vendor", "chassis_asset_tag", "board_asset_tag"):
        dmi[k] = (read_text("/sys/class/dmi/id/" + k, 200) or "").strip()
    text = " ".join(dmi.values()).lower()
    rules = [("aws", r"amazon ec2|amazon"), ("azure", r"7783-7084-3265-9085-8269-3286-77"), ("gcp", r"google"),
             ("digitalocean", r"digitalocean"), ("hetzner", r"hetzner"), ("oracle", r"oraclecloud"), ("openstack", r"openstack"),
             ("vmware", r"vmware"), ("hyper-v", r"microsoft corporation"), ("kvm", r"qemu|kvm")]
    for name, rx in rules:
        if re.search(rx, text):
            return {"name": name, "evidence": {k: v for k, v in dmi.items() if v}}
    return {"name": "unknown", "evidence": {k: v for k, v in dmi.items() if v}}


def mounts():
    res = []
    for line in (read_text("/proc/self/mounts") or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        src, target, fstype, opts = parts[0], parts[1].replace("\\040", " "), parts[2], parts[3]
        if fstype not in REAL_FS or any(under(target, d) for d in ALWAYS_DENY):
            continue
        try:
            sv = os.statvfs(target)
            size, avail = sv.f_blocks * sv.f_frsize, sv.f_bavail * sv.f_frsize
            used = size - sv.f_bfree * sv.f_frsize
        except OSError as e:
            note("mount " + target, e)
            size = avail = used = None
        res.append({"target": target, "source": src, "fstype": fstype, "readOnly": "ro" in opts.split(","),
                    "network": fstype in NETWORK_FS, "sizeBytes": size, "usedBytes": used, "freeBytes": avail})
    return res


def snapshot_support(ms):
    kinds = sorted({m["fstype"] for m in ms if m["fstype"] in ("btrfs", "zfs")})
    lvm = []
    rc, txt = run(["lvs", "--noheadings", "--units", "b", "--nosuffix", "-o", "lv_name,vg_name,lv_size,origin,vg_free"], 10)
    if rc == 0:
        for line in txt.splitlines():
            f = line.split()
            if len(f) >= 3:
                lvm.append({"lv": f[0], "vg": f[1], "sizeBytes": int(f[2]) if f[2].isdigit() else None})
    return {"filesystems": kinds, "lvm": lvm}


# ---- Software ----------------------------------------------------------------------------------------------------

def packages(family):
    if shutil.which("dpkg-query", path=RUN_ENV["PATH"]):
        rc, txt = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n"], 30)
        if rc != 0:
            note("installed packages (dpkg)", txt)
            return None
        items = [l.split("\t")[:3] for l in txt.splitlines() if l.endswith("ii ")]
        rc2, man = run(["apt-mark", "showmanual"], 20)
        manual = sorted(man.split()) if rc2 == 0 else None
        if manual is None:
            note("manually installed packages (apt-mark)", man)
        return {"manager": "dpkg", "count": len(items), "items": items, "manual": manual}
    if shutil.which("rpm", path=RUN_ENV["PATH"]):
        rc, txt = run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"], 60)
        if rc != 0:
            note("installed packages (rpm)", txt)
            return None
        items = sorted(l.split("\t")[:3] for l in txt.splitlines() if l)
        rc2, txt2 = run(["dnf", "repoquery", "--userinstalled", "--qf", "%{name}"], 60)
        manual = sorted(set(txt2.split())) if rc2 == 0 else None
        return {"manager": "rpm", "count": len(items), "items": items, "manual": manual}
    note("installed packages", "no dpkg or rpm on this server")
    return None


def services():
    rc, txt = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager"], 20)
    if rc is None or rc not in (0, 1):
        note("systemd services", txt)
        return None
    units = []
    for line in txt.splitlines():
        f = line.split(None, 4)
        if len(f) >= 4 and f[0].endswith(".service"):
            units.append({"unit": f[0], "load": f[1], "active": f[2], "sub": f[3]})
    rc, en = run(["systemctl", "list-unit-files", "--type=service,timer", "--state=enabled", "--no-legend", "--no-pager"], 20)
    enabled = sorted(l.split()[0] for l in en.splitlines() if l.strip()) if rc == 0 else []
    custom = []
    for d in ("/etc/systemd/system",):
        try:
            for e in os.scandir(d):
                if (e.name.endswith(".service") or e.name.endswith(".timer")) and e.is_file(follow_symlinks=False):
                    custom.append(e.path)
                elif e.name.endswith(".d") and e.is_dir(follow_symlinks=False):
                    custom.append(e.path + " (override)")
        except OSError as ex:
            note(d, ex)
    for u in units:
        u["enabled"] = u["unit"] in enabled
    return {
        "running": sum(1 for u in units if u["sub"] == "running"),
        "units": units,
        "enabledTimers": [n for n in enabled if n.endswith(".timer")],
        "custom": sorted(custom),
    }


def cron():
    res = {"systemCrontab": os.path.exists("/etc/crontab"), "cronD": [], "periodic": {}, "users": []}
    try:
        res["cronD"] = sorted(e.name for e in os.scandir("/etc/cron.d") if e.is_file() and not e.name.startswith("."))
    except OSError:
        pass
    for p in ("hourly", "daily", "weekly", "monthly"):
        try:
            res["periodic"][p] = sorted(e.name for e in os.scandir("/etc/cron." + p) if not e.name.startswith("."))
        except OSError:
            pass
    for d in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        try:
            for e in os.scandir(d):
                if e.is_file(follow_symlinks=False):
                    lines = [l for l in (read_text(e.path) or "").splitlines() if l.strip() and not l.lstrip().startswith("#")]
                    res["users"].append({"user": e.name, "entries": len(lines)})
            break
        except OSError:
            continue
    return res


def users_groups(extra_names):
    us = []
    for p in pwd.getpwall():
        if (p.pw_uid >= 1000 and p.pw_uid != 65534) or p.pw_name in extra_names:
            us.append({"name": p.pw_name, "uid": p.pw_uid, "gid": p.pw_gid, "home": p.pw_dir, "shell": p.pw_shell})
    names = {u["name"] for u in us}
    gs = []
    for g in grp.getgrall():
        if (g.gr_gid >= 1000 and g.gr_gid != 65534) or names & set(g.gr_mem) or g.gr_name in extra_names:
            gs.append({"name": g.gr_name, "gid": g.gr_gid, "members": sorted(g.gr_mem)})
    for u in us:
        u["groups"] = sorted(g["name"] for g in gs if u["name"] in g["members"])
    return us, gs


def firewall():
    res = []
    rc, txt = run(["ufw", "status"], 10)
    if rc is not None:
        res.append({"tool": "ufw", "active": rc == 0 and "Status: active" in txt})
    rc, txt = run(["firewall-cmd", "--state"], 10)
    if rc is not None:
        res.append({"tool": "firewalld", "active": rc == 0 and "running" in txt})
    rc, txt = run(["nft", "list", "ruleset"], 10)
    if rc == 0:
        res.append({"tool": "nftables", "rules": sum(1 for l in txt.splitlines() if l.strip() and not l.strip().startswith(("table", "chain", "}", "type", "policy")))})
    rc, txt = run(["iptables-save"], 10)
    if rc == 0:
        res.append({"tool": "iptables", "rules": sum(1 for l in txt.splitlines() if l.startswith("-A "))})
    return res


def listening():
    rc, txt = run(["ss", "-ltnupH"], 10)
    lines = txt.splitlines()
    if rc != 0:  # older ss has no -H: drop the header line instead
        rc, txt = run(["ss", "-ltnup"], 10)
        lines = txt.splitlines()[1:]
    if rc != 0:
        note("listening ports", txt)
        return None
    res = []
    for line in lines:
        f = line.split()
        if len(f) < 5:
            continue
        local = f[4]
        addr, _, port = local.rpartition(":")
        m = re.search(r'\(\("([^"]+)"', line)
        pm = re.search(r"pid=(\d+)", line)
        res.append({"proto": f[0], "address": addr, "port": port, "process": m.group(1) if m else None, "pid": int(pm.group(1)) if pm else None})
    return res[:200]


# OpsX's own plumbing on a server: its agents, their users, settings and state. Never offered or backed up as data.
OPSX_SELF = re.compile(r"/usr/local/lib/opsx/|/usr/local/bin/opsx-|opsx-recover|opsx-fsread|opsx-splunkc")
OPSX_PLUMBING = ["/usr/local/lib/opsx", "/usr/local/bin/opsx-*", "/home/opsx-*", "/etc/opsx", "/var/lib/opsx-recover", "/var/lib/opsx-restore"]
SECRET_ARG = re.compile(r"(pass|secret|token|key|credential|auth)", re.I)


def clean_argv(argv):
    """A command line without secret values: --password=x and the value after -p/--token style flags are replaced."""
    res, hide = [], False
    mysqlish = bool(argv) and re.search(r"mysql|mariadb", os.path.basename(argv[0]))
    for a in argv[:12]:
        a = re.sub(r"(://[^/:@\s]*:)[^@/\s]+@", r"\1<hidden>@", a)  # user:password@ in a connection URL
        if mysqlish and re.match(r"^-p.+", a):  # mysql -pSECRET
            res.append("-p<hidden>")
        elif hide:
            res.append("<hidden>")
            hide = False
        elif "=" in a and SECRET_ARG.search(a.split("=", 1)[0]):
            res.append(a.split("=", 1)[0] + "=<hidden>")
        elif a.startswith("-") and SECRET_ARG.search(a):
            res.append(a)
            hide = True
        else:
            res.append(a[:200])
    return res


def process_facts(procs, listen):
    """Long-running programs on this host (not in containers): what runs, as whom, from where, on which ports. OpsX
    recognises them with its signature catalog; anything it doesn't know is still listed. One entry per program."""
    ports = {}
    for l in listen or []:
        if l.get("pid"):
            ports.setdefault(l["pid"], set()).add("%s/%s" % (l["port"], l["proto"]))
    by_exe = {}
    for p in procs:
        argv = p.get("argv") or [""]
        exe = p.get("exe") or (argv[0] if argv[0].startswith("/") else None)
        exe = exe[:-10] if exe and exe.endswith(" (deleted)") else exe  # an upgraded package's program still running
        joined = " ".join(argv)
        if not exe or exe.startswith(("/usr/lib/systemd/", "/lib/systemd/")) or os.path.basename(exe) in (
                "bash", "sh", "dash", "zsh", "sudo", "su", "sshd", "agetty", "login", "sleep", "ps", "systemd", "cron", "crond", "dbus-daemon",
                "tar", "restic", "ss", "timeout", "nice", "env") or "/opsx-recover/" in exe or OPSX_SELF.search(joined):
            continue
        # An interpreter (python, node, java, perl, ruby) stands for the script it runs.
        if re.search(r"/(python[0-9.]*|node|java|perl|ruby|php[0-9.]*)$", exe):
            script = next((a for a in argv[1:] if a.startswith("/") and not a.startswith("-")), None)
            if script:
                exe = "%s %s" % (exe, script)
        stat_line = read_text("/proc/%d/stat" % p["pid"], 2000) or ""
        try:
            ppid = int(stat_line.rsplit(")", 1)[1].split()[1])
        except (IndexError, ValueError):
            ppid = None
        unit = None
        for line in (read_text("/proc/%d/cgroup" % p["pid"], 4000) or "").splitlines():
            m = re.search(r"/([^/]+\.service)", line)
            if m:
                unit = m.group(1)
        if ppid not in (1, None) and p["pid"] not in ports and not unit:
            continue  # a child of another program: its parent stands for it
        try:
            cwd = os.readlink("/proc/%d/cwd" % p["pid"])
        except OSError:
            cwd = None
        e = by_exe.setdefault(exe, {"exe": exe, "name": os.path.basename(exe.split(" ")[-1]), "argv": clean_argv(p.get("argv") or []), "user": user_of(p["uid"]),
                                    "cwd": cwd, "unit": unit, "pids": 0, "ports": set()})
        e["pids"] += 1
        e["ports"] |= ports.get(p["pid"], set())
        e["unit"] = e["unit"] or unit
    res = []
    for e in sorted(by_exe.values(), key=lambda x: x["exe"]):
        e["ports"] = sorted(e["ports"])[:20]
        res.append(e)
    return res[:200]


def unit_details():
    """Custom systemd services (/etc/systemd/system): the program, its folder, its user and settings files."""
    res = []
    try:
        entries = sorted(os.scandir("/etc/systemd/system"), key=lambda e: e.name)
    except OSError:
        return res
    for e in entries:
        if not e.name.endswith(".service") or not e.is_file(follow_symlinks=False):
            continue
        txt = read_text(e.path, 20000) or ""

        def val(k):
            m = re.search(r"^\s*%s\s*=\s*(.+)$" % k, txt, re.M)
            return m.group(1).strip() if m else None
        start = val("ExecStart") or ""
        prog = next((w for w in start.lstrip("@-:+!").split() if w.startswith("/")), None)
        env_files = [w.lstrip("-") for w in re.findall(r"^\s*EnvironmentFile\s*=\s*(.+)$", txt, re.M)]
        res.append({"unit": e.name, "file": e.path, "program": prog, "workingDir": val("WorkingDirectory"), "user": val("User"),
                    "environmentFiles": env_files[:5], "description": (val("Description") or "")[:120]})
    return res[:100]


def tools(conf):
    res = {}
    for name, argv in (("tar", ["tar", "--version"]), ("age", ["age", "--version"]), ("zstd", ["zstd", "--version"]), ("gzip", ["gzip", "--version"])):
        rc, txt = run(argv, 5)
        res[name] = txt.splitlines()[0].strip()[:80] if rc == 0 and txt else None
    try:
        os.makedirs(STATE, mode=0o700, exist_ok=True)
        sv = os.statvfs(STATE)
        res["stateFreeBytes"] = sv.f_bavail * sv.f_frsize
    except OSError as e:
        note(STATE, e)
    return res


# ---- Processes -----------------------------------------------------------------------------------------------------

def processes():
    """Host processes only (a container's processes are skipped: they belong to the Docker findings)."""
    try:
        me = os.stat("/proc/1/root") if os.geteuid() == 0 else None
    except OSError:
        me = None
    res = []
    for e in os.scandir("/proc"):
        if not e.name.isdigit():
            continue
        try:
            argv = (read_text("/proc/%s/cmdline" % e.name, 4000) or "").split("\0")
            if not argv or not argv[0]:
                continue
            if me is not None:
                try:
                    r = os.stat("/proc/%s/root" % e.name)
                    if (r.st_dev, r.st_ino) != (me.st_dev, me.st_ino):
                        continue
                except PermissionError:
                    pass  # root without CAP_SYS_PTRACE (a restricted container): keep it, with what is readable (its command line)
            exe = None
            try:
                exe = os.readlink("/proc/%s/exe" % e.name)
            except OSError:
                # Unreadable without CAP_SYS_PTRACE (restricted containers): its command line names the program.
                exe = argv[0] if argv[0].startswith("/") else None
            res.append({"pid": int(e.name), "argv": [a for a in argv if a][:12], "exe": exe, "uid": os.stat("/proc/" + e.name).st_uid})
        except OSError:
            continue
    return res


# ---- Applications (adapters' detect step) --------------------------------------------------------------------------

def splunk_homes(procs):
    found = {}
    for p in procs:
        if p["exe"] and p["exe"].endswith("/bin/splunkd"):
            found.setdefault(os.path.dirname(os.path.dirname(p["exe"])), []).append(p["pid"])
    for d in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"):
        try:
            for e in os.scandir(d):
                if e.name.lower().startswith("splunk") and e.name.endswith(".service"):
                    m = re.search(r"^ExecStart=\S*?(/\S+)/bin/splunk", read_text(e.path) or "", re.M)
                    if m:
                        found.setdefault(m.group(1), [])
        except OSError:
            pass
    for h in ("/opt/splunk", "/opt/splunkforwarder"):
        found.setdefault(h, [])
    return {h: pids for h, pids in found.items() if os.path.isfile(os.path.join(h, "etc", "splunk.version"))}


def parse_btool(txt):
    stanzas, cur = {}, None
    for line in txt.splitlines():
        m = re.match(r"^\[(.+)\]\s*$", line)
        if m:
            cur = stanzas.setdefault(m.group(1), {})
        elif cur is not None and "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    return stanzas


def bucket_counts(path):
    c = {"hot": 0, "warm": 0, "other": 0}
    try:
        for e in os.scandir(path):
            if not e.is_dir(follow_symlinks=False):
                continue
            if e.name.startswith("hot_"):
                c["hot"] += 1
            elif e.name.startswith(("db_", "rb_")):
                c["warm"] += 1
            elif not e.name.startswith("."):
                c["other"] += 1
    except OSError:
        return None
    return c


def detect_splunk(procs, secrets, measure_queue):
    apps = []
    for home, pids in sorted(splunk_homes(procs).items()):
        ver = kv_file(os.path.join(home, "etc", "splunk.version"))
        launch = kv_file(os.path.join(home, "etc", "splunk-launch.conf"))
        try:
            owner = user_of(os.stat(home).st_uid)
        except OSError:
            owner = None
        product = ver.get("PRODUCT") or ("splunkforwarder" if "forwarder" in home else "splunk")
        db = launch.get("SPLUNK_DB") or os.path.join(home, "var", "lib", "splunk")
        app = {
            "adapter": "splunk", "name": "Splunk Universal Forwarder" if product == "splunkforwarder" else "Splunk Enterprise",
            "support": "supported", "version": ver.get("VERSION"), "build": ver.get("BUILD"), "platform": ver.get("PLATFORM"),
            "home": home, "owner": owner, "running": bool(pids), "splunkDb": db, "paths": [], "indexes": [], "warnings": [],
        }
        app["paths"].append({"path": home + "/etc", "role": "configuration (apps, users, system/local, licenses)"})
        measure_queue.append((home + "/etc", 1))
        app["apps"] = len([e for e in os.scandir(home + "/etc/apps") if e.is_dir()]) if os.path.isdir(home + "/etc/apps") else 0
        server_conf = read_text(os.path.join(home, "etc", "system", "local", "server.conf")) or ""
        m = re.search(r"^\[clustering\][^\[]*?^\s*mode\s*=\s*(\w+)", server_conf, re.M | re.S)
        if m and m.group(1) not in ("disabled",):
            app["clusterMode"] = m.group(1)
            app["warnings"].append("Indexer clustering (mode %s) is out of scope for Phase 6: a single copy of clustered data needs Splunk's own procedure." % m.group(1))
        if os.path.exists(os.path.join(home, "etc", "auth", "splunk.secret")):
            secrets.append({"class": "application", "path": home + "/etc/auth/splunk.secret",
                            "why": "Splunk encrypts stored passwords with it; without it they must be re-entered after a restore"})
        lic = os.path.join(home, "etc", "licenses")
        if os.path.isdir(lic):
            app["licenseFiles"] = sum(len(fs) for _, _, fs in os.walk(lic))
        if product == "splunkforwarder":
            app["paths"].append({"path": home, "role": "whole installation (binaries, configuration, checkpoints)"})
            measure_queue.append((home, 2))
            apps.append(app)
            continue
        rc, txt = run([home + "/bin/splunk", "btool", "indexes", "list", "--no-log"], 90, as_user=owner)
        if rc != 0:
            note("Splunk index list (btool) in " + home, txt.strip()[-300:] if txt else "no output")
            app["warnings"].append("btool couldn't list the indexes, so index paths come from the default folder only.")
            stanzas = {}
        else:
            stanzas = parse_btool(txt)
        volumes = {k[7:]: v.get("path", "") for k, v in stanzas.items() if k.startswith("volume:")}

        def expand(p):
            p = p.replace("$SPLUNK_DB", db).replace("$SPLUNK_HOME", home)
            m2 = re.match(r"^volume:([^/]+)(/.*)?$", p)
            if m2:
                p = volumes.get(m2.group(1), "") + (m2.group(2) or "")
            return os.path.normpath(p) if p.startswith("/") else None

        roots = set()
        for name, s in sorted(stanzas.items()):
            if name.startswith("volume:") or name in ("default", "provider-family:hadoop") or name.startswith("provider:"):
                continue
            hp, cp, tp = expand(s.get("homePath", "")), expand(s.get("coldPath", "")), expand(s.get("thawedPath", ""))
            if not hp:
                continue
            idx = {"name": name, "disabled": s.get("disabled", "false").lower() in ("1", "true"), "datatype": s.get("datatype", "event"),
                   "homePath": hp, "coldPath": cp, "thawedPath": tp, "home": bucket_counts(hp), "cold": bucket_counts(cp) if cp else None,
                   "outsideHome": not under(hp, home) or (cp is not None and not under(cp, home))}
            app["indexes"].append(idx)
            for p in (hp, cp, tp):
                if p and os.path.isdir(p):
                    roots.add(p)
        if not stanzas and os.path.isdir(db):
            roots.add(db)
        for p in sorted(roots):
            measure_queue.append((p, 0))
            app["paths"].append({"path": p, "role": "indexed data"})
        app["paths"].append({"path": home, "role": "binaries and the rest of SPLUNK_HOME"})
        measure_queue.append((home, 2))
        out_of_home = [p for p in roots if not under(p, home)]
        if out_of_home:
            app["warnings"].append("%d index folder(s) are outside SPLUNK_HOME; they are restored to the same paths or remapped with your confirmation." % len(out_of_home))
        hot = sum((i["home"] or {}).get("hot", 0) for i in app["indexes"])
        app["hotBuckets"] = hot
        apps.append(app)
    return apps


def pgpass_files(data_dir, home, owner):
    """Password files that belong to an application's own PostgreSQL (Splunk 10 keeps one next to its data)."""
    c = [os.path.join(os.path.dirname(data_dir), ".pgpass"), os.path.join(os.path.dirname(os.path.dirname(data_dir)), ".pgpass")]
    if home:
        c.append(os.path.join(home, "var", "packages", "data", "postgres", ".pgpass"))
    try:
        c.append(os.path.join(pwd.getpwnam(owner).pw_dir, ".pgpass"))
    except (KeyError, TypeError):
        pass
    return [x for i, x in enumerate(c) if os.path.isfile(x) and x not in c[:i]]


LIB_MISSING = re.compile(r"^\s*(\S+) => not found", re.M)
LIB_ERROR = re.compile(r"error while loading shared libraries: ([^:\s]+)")


def find_file_dir(root, name, depth=6):
    """The folder inside an installation that holds a file (a library), skipping its data."""
    base = root.rstrip("/").count("/")
    for here, dirs, files in os.walk(root):
        if name in files:
            return here
        dirs[:] = [x for x in dirs if here.count("/") - base < depth and not (here == root and x in ("var", "etc"))]
    return None


def lib_env(program, root):
    """An application's own program may load libraries that only its own launcher puts on the path (Splunk's psql loads
    libpq from $SPLUNK_HOME/lib, which `splunk cmd` adds). ldd names what it can't find; those are looked up inside the
    installation. Returns ({"LD_LIBRARY_PATH": ...} or {}, [libraries still missing])."""
    rc, txt = run(["ldd", program], 10)
    if rc is None:  # no ldd: the installation's usual library folders
        dirs = [d for d in (os.path.join(root, "lib"), os.path.join(root, "lib64"), os.path.join(os.path.dirname(os.path.dirname(program)), "lib")) if os.path.isdir(d)]
        return ({"LD_LIBRARY_PATH": ":".join(dict.fromkeys(dirs))} if dirs else {}), []
    missing = LIB_MISSING.findall(txt or "")
    dirs, still = [], []
    for name in missing:
        d = find_file_dir(root, name)
        if d:
            dirs.append(d)
        else:
            still.append(name)
    return ({"LD_LIBRARY_PATH": ":".join(dict.fromkeys(dirs))} if dirs else {}), still


def pg_running(b):
    """Is the PostgreSQL of this data folder running now (its postmaster.pid names a live process)?"""
    pid = (read_text(os.path.join(b.get("dataDir") or "/nonexistent", "postmaster.pid"), 200) or "").splitlines()
    try:
        os.kill(int(pid[0]), 0)
        return True
    except (IndexError, ValueError, ProcessLookupError):
        return False
    except PermissionError:
        return True


def pg_login(b, home):
    """How to log in to an application's own PostgreSQL as its owner: its socket or 127.0.0.1, users named in its own
    .pgpass (the password stays in that file: libpq reads it through PGPASSFILE, the agent never does), then the usual
    roles. Its programs get the libraries they need from inside the installation. Returns {ok, user, conn, env, why,
    kind}: kind "library" (its programs can't start) or "login" (no login accepted)."""
    psql = os.path.join(b["binDir"], "psql")
    libs, missing = lib_env(psql, home or os.path.dirname(b["binDir"]))
    if missing:
        return {"ok": False, "kind": "library", "why": "its programs can't load %s, which isn't inside %s either" % (", ".join(missing), home or b["binDir"])}
    files = pgpass_files(b.get("dataDir") or "", home, b.get("owner"))
    users = []
    for f in files:
        for line in (read_text(f, 20000) or "").splitlines():
            parts = line.split(":")
            if len(parts) >= 5 and not line.startswith("#") and parts[3] and parts[3] != "*" and parts[3] not in users:
                users.append(parts[3])
    users += [u for u in (b.get("owner"), "postgres", "splunk") if u and u not in users]
    hosts = [b["socketDir"], "127.0.0.1", "localhost"]
    why = ""
    for f in files or [None]:
        env = dict({"PGCONNECT_TIMEOUT": "5"}, **libs)
        if f:
            env["PGPASSFILE"] = f
        for u in users:
            for h in hosts:
                conn = ["-h", h, "-p", str(b["port"])]
                rc, txt = run([psql, "-X", "-At", "-w"] + conn + ["-U", u, "-d", "postgres", "-c",
                               "select datname || ' ' || pg_database_size(datname) from pg_database where not datistemplate order by 1"], 20, as_user=b.get("owner"), env_extra=env)
                if rc == 0:
                    dbs = [{"name": l.rsplit(" ", 1)[0], "sizeBytes": int(l.rsplit(" ", 1)[1])} for l in (txt or "").splitlines() if l.rsplit(" ", 1)[-1].isdigit()]
                    return {"ok": True, "user": u, "conn": conn, "env": env, "via": f, "databases": dbs}
                m = LIB_ERROR.search(txt or "")
                if m:
                    return {"ok": False, "kind": "library", "why": "its programs can't load %s (%s)" % (m.group(1), ((txt or "").strip().splitlines() or [""])[-1][-160:])}
                why = (txt or "").strip().splitlines()[-1][-200:] if (txt or "").strip() else why
    return {"ok": False, "kind": "login", "why": why or "no password file and no local login", "tried": users[:6]}


def find_tool_dir(home, tool, depth=5, also=()):
    """The folder inside an installation that holds a program (Splunk's own pg_dumpall, with the ones it needs), skipping
    its data and settings."""
    base = home.rstrip("/").count("/")
    for root, dirs, files in os.walk(home):
        if tool in files and os.access(os.path.join(root, tool), os.X_OK) and all(t in files for t in also):
            return root
        dirs[:] = [x for x in dirs if root.count("/") - base < depth and not (root == home and x in ("var", "etc"))]
    return None


def detect_postgres(procs, measure_queue, splunks=()):
    apps, seen = [], set()
    clusters = []
    rc, txt = run(["pg_lsclusters", "--no-header"], 10)
    if rc == 0:
        for line in txt.splitlines():
            f = line.split()
            if len(f) >= 6:
                clusters.append({"version": f[0], "cluster": f[1], "port": f[2], "status": f[3], "owner": f[4], "dataDir": f[5]})
    for p in procs:
        a = p["argv"]
        if a and os.path.basename(a[0]) in ("postgres", "postmaster") and "-D" in a:
            d = a[a.index("-D") + 1] if a.index("-D") + 1 < len(a) else None
            if d and not any(c["dataDir"] == d for c in clusters):
                clusters.append({"version": (read_text(os.path.join(d, "PG_VERSION")) or "").strip() or None, "cluster": None,
                                 "port": None, "status": "online", "owner": user_of(p["uid"]), "dataDir": d})
    for c in clusters:
        d = c["dataDir"]
        if d in seen:
            continue
        seen.add(d)
        host = next((s for s in splunks if under(os.path.realpath(d), os.path.realpath(s["home"]))), None)
        if host:  # Splunk Enterprise 10 ships and runs its own PostgreSQL: a part of Splunk, dumped with Splunk's own tools
            pid = (read_text(os.path.join(d, "postmaster.pid"), 2000) or "").splitlines()
            exe = next((p["exe"] for p in procs if p["exe"] and os.path.basename(p["exe"]) in ("postgres", "postmaster") and d in (p["argv"] or [])), None)
            bin_dir = os.path.dirname(exe) if exe and under(os.path.realpath(exe), os.path.realpath(host["home"])) else None
            # pg_dumpall runs the pg_dump next to it: the folder must hold both.
            if not bin_dir or not all(os.path.isfile(os.path.join(bin_dir, t)) for t in ("pg_dumpall", "pg_dump", "psql")):
                bin_dir = find_tool_dir(host["home"], "pg_dumpall", also=("pg_dump", "psql"))
            host["bundled"] = host.get("bundled", []) + [{
                "name": "PostgreSQL", "version": c["version"], "dataDir": d, "running": c["status"] == "online", "owner": c["owner"],
                # postmaster.pid: pid, data dir, start time, port, socket folder, listen address
                "port": pid[3].strip() if len(pid) > 3 and pid[3].strip().isdigit() else None,
                "socketDir": pid[4].strip() if len(pid) > 4 and pid[4].strip().startswith("/") else None,
                "binDir": bin_dir if bin_dir and os.path.isfile(os.path.join(bin_dir, "pg_dumpall")) else None}]
            host["warnings"].append("Splunk runs its own PostgreSQL %s in %s: it is dumped with its own pg_dumpall during the backup (its files alone, copied while it runs, aren't a safe backup)." % (c["version"] or "(version unknown)", d))
            continue
        owner = c["owner"] or "postgres"
        app = {"adapter": "postgresql", "name": "PostgreSQL", "support": "supported", "version": c["version"], "dataDir": d,
               "port": c["port"], "running": c["status"] == "online", "owner": owner, "databases": None, "paths": [{"path": d, "role": "database files (captured with pg_dump, not copied)"}],
               "warnings": []}
        measure_queue.append((d, 1))
        if app["running"]:
            argv = ["psql", "-X", "-A", "-t", "-F", "\t", "-c", "select datname, pg_database_size(datname) from pg_database where not datistemplate order by 1"]
            if c["port"]:
                argv[1:1] = ["-p", str(c["port"])]
            rc, txt = run(argv, 20, as_user=owner)
            if rc == 0:
                app["databases"] = [{"name": l.split("\t")[0], "sizeBytes": int(l.split("\t")[1])} for l in txt.splitlines() if "\t" in l]
            else:
                note("PostgreSQL databases in " + d, txt)
        tbs = os.path.join(d, "pg_tblspc")
        try:
            links = [os.readlink(e.path) for e in os.scandir(tbs) if e.is_symlink()]
            if links:
                app["tablespaces"] = links
        except OSError:
            pass
        apps.append(app)
    return apps


def detect_mysql(procs, measure_queue):
    """MySQL or MariaDB on this host: dumped with mysqldump (one consistent transaction for InnoDB), never copied live."""
    apps, seen = [], set()
    for p in procs:
        exe = p.get("exe") or ""
        if os.path.basename(exe) not in ("mysqld", "mariadbd"):
            continue
        argv = p.get("argv") or []
        opt = lambda k: next((a.split("=", 1)[1] for a in argv if a.startswith("--%s=" % k)), None)
        d = opt("datadir") or "/var/lib/mysql"
        if d in seen:
            continue
        seen.add(d)
        rc, ver = run([exe, "--version"], 10)
        apps.append({"adapter": "mysql", "name": "MariaDB" if "mariadb" in (exe + (ver or "")).lower() else "MySQL", "support": "supported",
                     "version": (re.search(r"Ver\s+(\S+)", ver or "") or re.search(r"(\d+\.\d+\.\d+)", ver or "") or [None, None])[1] if rc == 0 else None,
                     "dataDir": d, "socket": opt("socket"), "port": opt("port"), "running": True, "owner": user_of(p["uid"]),
                     "paths": [{"path": d, "role": "database files (captured with mysqldump, not copied)"}],
                     "warnings": ["Dumped with mysqldump as root over the local socket: InnoDB tables in one consistent transaction; other engines (MyISAM) may change during the dump."]})
        measure_queue.append((d, 1))
    return apps


def docker_state(measure_queue, secrets):
    rc, ver = run(["docker", "version", "--format", "{{.Server.Version}}"], 15)
    if rc is None and ver == "not installed":
        return None
    if rc != 0:
        note("Docker", ver)
        return {"present": True, "reachable": False}
    res = {"present": True, "reachable": True, "version": ver.strip(), "containers": [], "volumes": [], "projects": [], "images": []}
    rc, ids = run(["docker", "ps", "-aq", "--no-trunc"], 15)
    ids = ids.split() if rc == 0 else []
    images = set()
    if ids:
        rc, txt = run(["docker", "inspect"] + ids[:300], 30)
        try:
            items = json.loads(txt) if rc == 0 else []
        except ValueError:
            items = []
            note("docker inspect", "unreadable answer")
        for c in items:
            labels = (c.get("Config") or {}).get("Labels") or {}
            images.add(c.get("Image"))
            res["containers"].append({
                "name": (c.get("Name") or "").lstrip("/"), "image": (c.get("Config") or {}).get("Image"), "imageId": c.get("Image"),
                "state": (c.get("State") or {}).get("Status"), "restart": ((c.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name"),
                "project": labels.get("com.docker.compose.project"), "service": labels.get("com.docker.compose.service"),
                "workingDir": labels.get("com.docker.compose.project.working_dir"), "configFiles": labels.get("com.docker.compose.project.config_files"),
                "mounts": [{"type": m.get("Type"), "name": m.get("Name"), "source": m.get("Source"), "target": m.get("Destination")} for m in c.get("Mounts") or []],
            })
    if images:
        # docker prints the images it found even when one is gone (and then exits 1), so parse what came back.
        rc, txt = run(["docker", "image", "inspect"] + sorted(i for i in images if i), 30)
        try:
            for im in json.loads(txt) if rc is not None and txt.lstrip().startswith("[") else []:
                digests = im.get("RepoDigests") or []
                res["images"].append({"id": im.get("Id"), "tags": im.get("RepoTags") or [], "digests": digests, "sizeBytes": im.get("Size"),
                                      "source": "registry" if digests else "local build (needs docker image save)"})
        except ValueError:
            note("docker image inspect", "unreadable answer")
    rc, names = run(["docker", "volume", "ls", "-q"], 15)
    names = names.split() if rc == 0 else []
    if names:
        rc, txt = run(["docker", "volume", "inspect"] + names[:300], 20)
        try:
            for v in json.loads(txt) if rc == 0 else []:
                labels = v.get("Labels") or {}
                used = [c["name"] for c in res["containers"] if any(m["name"] == v.get("Name") for m in c["mounts"])]
                res["volumes"].append({"name": v.get("Name"), "driver": v.get("Driver"), "mountpoint": v.get("Mountpoint"),
                                       "project": labels.get("com.docker.compose.project"), "usedBy": used})
                if v.get("Mountpoint"):
                    measure_queue.append((v["Mountpoint"], 1))
        except ValueError:
            note("docker volume inspect", "unreadable answer")
    projects = {}
    for c in res["containers"]:
        if c["project"]:
            p = projects.setdefault(c["project"], {"name": c["project"], "workingDir": c["workingDir"], "configFiles": c["configFiles"], "services": []})
            p["services"].append(c["service"])
    for p in projects.values():
        p["services"] = sorted(set(s for s in p["services"] if s))
        wd = p["workingDir"]
        if wd and os.path.exists(os.path.join(wd, ".env")):
            secrets.append({"class": "application", "path": os.path.join(wd, ".env"), "why": "Compose settings file; often holds passwords and keys"})
    res["projects"] = sorted(projects.values(), key=lambda p: p["name"])
    return res


def container_apps(docker):
    """Applications recognised inside containers: noted, captured through the Docker adapter (or a database dump)."""
    apps = []
    if not docker or not docker.get("reachable"):
        return apps
    def is_opsx(p):
        # An OpsX install: its compose project runs the OpsX server image, or its folder is OpsX's deploy/ (next to cli/opsxctl).
        wd = p["workingDir"] or ""
        return (any(c["project"] == p["name"] and (c["image"] or "").startswith("opsx-server") for c in docker["containers"])
                or (wd and os.path.isfile(os.path.join(os.path.dirname(wd), "cli", "opsxctl"))))

    def volumes_of(c):
        return [m["name"] for m in c["mounts"] if m["type"] == "volume" and m["name"]]

    for p in [p for p in docker["projects"] if is_opsx(p)]:
        wd = p["workingDir"] or ""
        img = next((c["image"] for c in docker["containers"] if c["project"] == p["name"] and (c["image"] or "").startswith("opsx-server")), None)
        vols = sorted({v for c in docker["containers"] if c["project"] == p["name"] for v in volumes_of(c)})
        apps.append({"adapter": "opsx", "name": "OpsX", "support": "supported", "version": img.split(":")[-1] if img and ":" in img else None,
                     "project": p["name"], "deployDir": wd, "volumes": vols, "paths": [{"path": wd, "role": "deployment folder (compose file, settings)"}],
                     "warnings": ["OPSX_MASTER_KEY is a secret class: excluded unless you approve it; a restore needs it to read stored secrets."]})
    for c in docker["containers"]:
        img = (c["image"] or "").lower()
        if any(a["adapter"] == "opsx" and a["project"] == c["project"] for a in apps):
            continue
        if re.search(r"(^|/)postgres(:|$)|postgis", img):
            apps.append({"adapter": "postgresql", "name": "PostgreSQL (container %s)" % c["name"], "support": "supported", "container": c["name"],
                         "running": c["state"] == "running", "volumes": volumes_of(c), "paths": [],
                         "warnings": ["Captured with pg_dump through docker exec, not by copying its volume."]})
        elif re.search(r"(^|/)(mysql|mariadb|percona)(:|$)", img):
            apps.append({"adapter": "mysql", "name": "%s (container %s)" % ("MariaDB" if "mariadb" in img else "MySQL", c["name"]), "support": "supported",
                         "container": c["name"], "running": c["state"] == "running", "volumes": volumes_of(c), "paths": [],
                         "warnings": ["Captured with mysqldump through docker exec (the root password from the container's own environment), not by copying its volume."]})
    return apps


def detect_wazuh(secrets, measure_queue):
    """Wazuh manager (and indexer/dashboard configuration) on this host. Partly supported: configuration, rules, agent
    keys and alert logs are captured as files; the indexer's data needs the indexer's own snapshot."""
    if not os.path.isfile("/var/ossec/bin/wazuh-control"):
        return []
    rc, ver = run(["/var/ossec/bin/wazuh-control", "info", "-v"], 10)
    roles = [("/var/ossec/etc", "manager configuration, agent keys, shared agent configuration"), ("/var/ossec/ruleset", "built-in rules and decoders"),
             ("/var/ossec/api/configuration", "API configuration"), ("/var/ossec/logs/alerts", "alert log files"), ("/var/ossec/logs/archives", "archived events"),
             ("/var/ossec/queue/agents-timestamp", "agent registration times"), ("/var/ossec/queue/rids", "agent message counters"),
             ("/var/ossec/var/multigroups", "agent multi-groups"), ("/etc/wazuh-indexer", "indexer configuration"), ("/etc/wazuh-dashboard", "dashboard configuration"),
             ("/etc/filebeat", "Filebeat (alerts to the indexer) configuration")]
    paths = [{"path": p, "role": why} for p, why in roles if os.path.exists(p)]
    for p in paths:
        measure_queue.append((p["path"], 1))
    app = {"adapter": "wazuh", "name": "Wazuh", "support": "partial", "version": ver.strip() if rc == 0 else None, "home": "/var/ossec",
           "running": any(os.path.exists("/var/ossec/var/run/%s.pid" % d) or bool(glob_pids(d)) for d in ("wazuh-analysisd", "wazuh-remoted")),
           "paths": paths, "warnings": ["Partly supported: configuration, rules, agent keys and alert logs are captured; restore onto the same Wazuh version, installed first."]}
    if os.path.isdir("/var/lib/wazuh-indexer"):
        app["indexerData"] = "/var/lib/wazuh-indexer"
        measure_queue.append(("/var/lib/wazuh-indexer", 2))
        app["warnings"].append("The Wazuh indexer's data (/var/lib/wazuh-indexer) isn't copied as files: use the indexer's snapshot feature for alert history.")
    if os.path.exists("/var/ossec/etc/client.keys"):
        secrets.append({"class": "credential", "path": "/var/ossec/etc/client.keys", "why": "Wazuh agent keys; without them every agent must enrol again"})
    for p in ("/etc/wazuh-indexer/certs", "/etc/wazuh-dashboard/certs", "/etc/filebeat/certs"):
        if os.path.isdir(p):
            secrets.append({"class": "private-key", "path": p, "why": "Wazuh TLS certificates and their private keys"})
    return [app]


def glob_pids(name):
    try:
        return [e.name for e in os.scandir("/proc") if e.name.isdigit() and (read_text("/proc/%s/comm" % e.name, 64) or "").strip() == name[:15]]
    except OSError:
        return []


def candidate_folders(claimed, measure_queue):
    """Folders that often hold application data no adapter knows: offered to the generic files adapter."""
    res = []

    def add(path, why, priority=3):
        if any(under(path, c) for c in claimed) or os.path.basename(path).startswith("opsx-") or path in ("/opt/containerd",):
            return
        inside = [c for c in claimed if under(c, path)]
        res.append({"path": path, "why": why, "contains": inside[:10]})
        measure_queue.append((path, priority))

    for base, why in (("/opt", "application folder"), ("/srv", "served data"), ("/home", "user home")):
        try:
            for e in sorted(os.scandir(base), key=lambda e: e.name):
                if e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
                    add(e.path, why)
        except OSError:
            pass
    for p, why in (("/var/www", "web content"), ("/usr/local/bin", "local scripts"), ("/usr/local/sbin", "local scripts"), ("/root", "root's home: may hold keys, included only by choice")):
        if os.path.isdir(p):
            add(p, why)
    for p in ("/etc", "/var/log"):
        measure_queue.append((p, 3))
    return res


def not_portable():
    items = []
    checks = [
        ("/var/lib/cloud", "cloud-init state of this provider"), ("/etc/netplan", "network settings for this machine's interfaces"),
        ("/etc/sysconfig/network-scripts", "network settings for this machine's interfaces"), ("/etc/NetworkManager/system-connections", "network settings"),
        ("/etc/fstab", "disk identifiers of this machine"), ("/etc/machine-id", "this machine's identity; a new one is generated"),
        ("/etc/hostname", "this machine's name"), ("/snap/amazon-ssm-agent", "AWS Systems Manager agent (provider-specific)"),
        ("/usr/bin/amazon-ssm-agent", "AWS Systems Manager agent (provider-specific)"), ("/usr/sbin/waagent", "Azure guest agent"),
        ("/usr/bin/google_guest_agent", "Google Cloud guest agent"), ("/boot", "boot loader and kernel of this machine"),
    ]
    for p, why in checks:
        if os.path.exists(p):
            items.append({"path": p, "why": why})
    keys = [e.name for e in os.scandir("/etc/ssh")] if os.path.isdir("/etc/ssh") else []
    if any(n.startswith("ssh_host_") for n in keys):
        items.append({"path": "/etc/ssh/ssh_host_*", "why": "SSH host keys: excluded by default (decision A5); the new server keeps its own"})
    agents = sorted(n for n in os.listdir("/usr/local/bin") if n.startswith("opsx-")) if os.path.isdir("/usr/local/bin") else []
    if agents:
        items.append({"path": "/usr/local/bin/" + ",".join(agents), "why": "OpsX's own agents: set up again on the new server"})
    return items


def find_secrets(users, secrets):
    for p in ("/etc/ssl/private", "/etc/pki/tls/private"):
        try:
            n = len([e for e in os.scandir(p) if e.is_file()])
            if n:
                secrets.append({"class": "private-key", "path": p, "why": "%d TLS private key file(s)" % n})
        except OSError:
            pass
    homes = sorted({u["home"] for u in users if u["home"] and u["home"] != "/"} | {"/root"})
    for h in homes:
        for rel, cls, why in ((".ssh", "private-key", "SSH private keys"), (".aws/credentials", "credential", "AWS credentials"),
                              (".kube/config", "credential", "Kubernetes credentials"), (".docker/config.json", "credential", "registry credentials"),
                              (".pgpass", "credential", "PostgreSQL passwords"), (".netrc", "credential", "login passwords")):
            p = os.path.join(h, rel)
            if rel == ".ssh":
                try:
                    ks = [e.name for e in os.scandir(p) if e.name.startswith("id_") and not e.name.endswith(".pub")]
                    if ks:
                        secrets.append({"class": cls, "path": p, "why": "%d %s" % (len(ks), why)})
                except OSError:
                    pass
            elif os.path.exists(p):
                secrets.append({"class": cls, "path": p, "why": why})


# ---- Sizes -----------------------------------------------------------------------------------------------------------

def measure(path, deny, until, seen, skip=()):
    """Size of one tree on one filesystem: apparent bytes, allocated bytes, files. Stops at the time limit (partial).
    Folders in `skip` are measured on their own, so they aren't counted twice."""
    r = {"path": path, "bytes": 0, "allocatedBytes": 0, "files": 0, "dirs": 0, "denied": 0, "partial": False, "otherMounts": [], "excluded": []}
    try:
        top = os.lstat(path)
    except OSError as e:
        r["error"] = str(e)
        return r
    stack = [path]
    while stack:
        if time.time() > until:
            r["partial"] = True
            break
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            r["denied"] += 1
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    r["denied"] += 1
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if e.path in skip:
                        continue
                    if any(under(e.path, x) for x in deny):
                        r["excluded"].append(e.path)
                    elif st.st_dev != top.st_dev:
                        r["otherMounts"].append(e.path)
                    else:
                        r["dirs"] += 1
                        stack.append(e.path)
                    continue
                if st.st_nlink > 1:
                    key = (st.st_dev, st.st_ino)
                    if key in seen:
                        continue
                    seen.add(key)
                r["files"] += 1
                r["bytes"] += st.st_size
                r["allocatedBytes"] += st.st_blocks * 512
    r["otherMounts"] = r["otherMounts"][:20]
    r["excluded"] = r["excluded"][:20]
    return r


def measure_all(queue, conf):
    """Measures the queued folders in priority order (0 = data first) within the time left; the rest is 'not measured'."""
    done, seen, res = set(), set(), []
    queued = {os.path.normpath(p) for p, _ in queue}
    for path, prio in sorted(queue, key=lambda x: (x[1], x[0])):
        path = os.path.normpath(path)
        if path in done or not os.path.isdir(path):
            continue
        done.add(path)
        if any(under(path, d) for d in conf["DENY"]) or not any(under(path, r) for r in conf["ROOTS"]):
            res.append({"path": path, "excludedBy": "recovery.conf"})
            continue
        left = SIZE_DEADLINE - time.time()
        if left < 1:
            res.append({"path": path, "notMeasured": "time limit reached"})
            continue
        skip = {q for q in queued if q != path and under(q, path)}
        res.append(measure(path, conf["DENY"], time.time() + min(left, 90), seen, skip))
    return res


def attach_sizes(inv):
    """Totals per application, index, candidate folder and volume, from the measured folders (each counted once)."""
    by = {s["path"]: s for s in inv["sizes"]}

    def total(paths):
        got = [by.get(os.path.normpath(p)) for p in paths if p]
        got = [g for g in got if g]
        if not got:
            return None, True
        return sum(g.get("bytes", 0) for g in got), any(g.get("partial") or "notMeasured" in g or "error" in g for g in got)

    vol_path = {v["name"]: v["mountpoint"] for v in (inv.get("docker") or {}).get("volumes", [])}
    for a in inv["apps"]:
        b, partial = total([p["path"] for p in a.get("paths", [])] + [vol_path.get(v) for v in a.get("volumes", [])])
        a["bytes"], a["sizePartial"] = b, partial
        for i in a.get("indexes", []):
            i["bytes"], i["sizePartial"] = total([i["homePath"], i["coldPath"], i["thawedPath"]])
    for c in inv["candidates"]:
        c["bytes"], c["sizePartial"] = total([c["path"]])
    d = inv.get("docker") or {}
    for v in d.get("volumes", []):
        v["bytes"], v["sizePartial"] = total([v["mountpoint"]])
    for p in ("/etc", "/var/log"):
        s = by.get(p)
        inv.setdefault("system", {})[p] = s.get("bytes") if s else None


# ---- Verbs -----------------------------------------------------------------------------------------------------------

def v_info(_a, conf):
    inv = os.path.join(STATE, "inventory.json.z")
    try:
        last = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(os.stat(inv).st_mtime))
    except OSError:
        last = None
    osr = kv_file("/etc/os-release")
    out({"opsx_recover": 1, "version": VERSION, "root": os.geteuid() == 0, "host": socket.gethostname(), "os": osr.get("PRETTY_NAME"),
         "arch": os.uname().machine, "python": "%d.%d.%d" % sys.version_info[:3], "roots": conf["ROOTS"], "deny": conf["DENY"],
         "lastDiscovery": last, "verbs": sorted(VERBS), "tools": dict({t: bool(shutil.which(t, path=RUN_ENV["PATH"])) for t in ("tar", "openssl")}, restic=bool(restic_bin(None))),
         "exports": bool((conf.get("SIGNING_KEY") or "").strip()), "stores": allowed_stores(conf), "sealKey": agent_public_key()})


def summary_of(inv):
    """What fits in one answer: everything except the long lists (they come with the paged inventory)."""
    s = json.loads(json.dumps(inv))
    if s.get("packages"):
        s["packages"] = {"manager": s["packages"]["manager"], "count": s["packages"]["count"],
                         "manual": len(s["packages"]["manual"]) if s["packages"].get("manual") is not None else None}
    if s.get("services"):
        s["services"] = {"running": s["services"]["running"], "units": len(s["services"]["units"]),
                         "enabledTimers": len(s["services"]["enabledTimers"]), "custom": s["services"]["custom"][:40]}
    if s.get("listening") is not None:
        s["listening"] = len(s["listening"])
    d = s.get("docker")
    if d and d.get("reachable"):
        s["docker"] = {"present": True, "reachable": True, "version": d.get("version"), "containers": len(d["containers"]),
                       "running": sum(1 for c in d["containers"] if c["state"] == "running"), "volumes": len(d["volumes"]),
                       "images": len(d["images"]), "localImages": sum(1 for i in d["images"] if not i["digests"]),
                       "projects": [{"name": p["name"], "workingDir": p["workingDir"], "services": p["services"]} for p in d["projects"]]}
    for a in s.get("apps", []):
        if len(a.get("indexes", [])) > 60:
            a["indexes"] = a["indexes"][:60]
            a["indexesTrimmed"] = True
    trimmed = []
    for key in ("processes", "units", "sizes", "groups", "users", "cron", "mounts"):
        if len(encode(s)) <= BUDGET:
            break
        if key in s:
            s[key] = "in the full inventory"
            trimmed.append(key)
    s["trimmed"] = trimmed
    return s


def v_discover(_a, conf):
    try:
        os.makedirs(STATE, mode=0o700, exist_ok=True)
        lock = open(os.path.join(STATE, "discover.lock"), "w")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fail("a discovery is already running on this server", "refused")
    except OSError as e:
        fail("can't use %s: %s" % (STATE, e))
    if os.geteuid() != 0:
        note("the whole discovery", "the agent isn't running as root, so other users' folders and some commands are missing")
    secrets, queue = [], []
    facts = host_facts()
    ms = mounts()
    procs = processes()
    apps = detect_splunk(procs, secrets, queue)
    apps += detect_postgres(procs, queue, apps)
    apps += detect_mysql(procs, queue)
    docker = docker_state(queue, secrets)
    apps += container_apps(docker)
    apps += detect_wazuh(secrets, queue)
    users, groups = users_groups({a.get("owner") for a in apps if a.get("owner")})
    find_secrets(users, secrets)
    claimed = [p["path"] for a in apps for p in a.get("paths", [])]
    candidates = candidate_folders(claimed, queue)
    listen = listening()
    units = unit_details()
    progs = process_facts(procs, listen)
    # Folders of custom services and unrecognised programs are measured too: OpsX offers them as backup targets.
    for d in sorted({u["workingDir"] for u in units if u.get("workingDir", "") and u["workingDir"].startswith("/")} |
                    {p["cwd"] for p in progs if p.get("cwd") and p["cwd"] not in ("/", "/root") and not p["cwd"].startswith(("/proc", "/sys", "/dev", "/run", "/tmp"))}):
        if not any(under(d, c) for c in claimed) and not any(c["path"] == d for c in candidates):
            queue.append((d, 3))
    inv = {
        "opsx_recover": 1, "agentVersion": VERSION, "format": 2, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": facts, "mounts": ms, "snapshots": snapshot_support(ms), "packages": packages(facts["os"]["family"]),
        "processes": progs, "units": units,
        "services": services(), "cron": cron(), "users": users, "groups": groups, "firewall": firewall(), "listening": listen,
        "docker": docker, "apps": apps, "candidates": candidates, "secrets": secrets, "notPortable": not_portable(),
        "tools": tools(conf), "scope": {"roots": conf["ROOTS"], "deny": conf["DENY"]},
    }
    inv["sizes"] = measure_all(queue, conf)
    attach_sizes(inv)
    inv["unreadable"] = UNREADABLE
    inv["seconds"] = round(time.time() - START, 1)
    blob = zlib.compress(json.dumps(inv, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode("utf-8"), 9)
    digest = hashlib.sha256(blob).hexdigest()
    tmp = os.path.join(STATE, ".inventory.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(blob)
    os.replace(tmp, os.path.join(STATE, "inventory.json.z"))
    s = summary_of(inv)
    s["inventory"] = {"sha256": digest, "bytes": len(blob), "pages": (len(blob) + PAGE_BYTES - 1) // PAGE_BYTES}
    out(s)


def v_inventory(a, _conf):
    page = a.get("page")
    if not isinstance(page, int) or page < 0:
        fail("page must be a number from 0", "refused")
    try:
        with open(os.path.join(STATE, "inventory.json.z"), "rb") as f:
            blob = f.read()
    except OSError:
        fail("no inventory yet: run discover first", "refused")
    digest = hashlib.sha256(blob).hexdigest()
    if a.get("sha256") and a["sha256"] != digest:
        fail("the inventory changed (another discovery ran); start again", "refused")
    pages = (len(blob) + PAGE_BYTES - 1) // PAGE_BYTES
    if page >= pages:
        fail("there are only %d pages" % pages, "refused")
    out({"page": page, "pages": pages, "sha256": digest, "data": base64.b64encode(blob[page * PAGE_BYTES:(page + 1) * PAGE_BYTES]).decode("ascii")})


# ---- Backups to S3 (ADR-0016 amendment 4) -------------------------------------------------------------------------------
# A plan arrives in chunks (prepare), signed by OpsX with its Ed25519 key; the agent checks the signature against
# SIGNING_KEY in recovery.conf, every path against ROOTS/DENY and the bucket against STORES before it accepts it. Its
# secrets (a one-hour S3 session for this application only, and the repository's password) are encrypted to this
# server's key (RSA-OAEP, agent-key.pem, made here and never sent anywhere). `start` runs the plan in the background
# (_run); `status` reports progress; `renew` brings a fresh session, signed by OpsX, while a long backup runs. Each
# stream (a folder's tar, a database dump) goes uncompressed into one Restic snapshot, straight from this server to S3;
# Restic compresses, deduplicates and encrypts. A stream that finished is never sent again when a job is resumed.

JOBS = os.path.join(STATE, "jobs")
ADAPTER_NAMES = ("linux", "files", "postgresql", "mysql", "docker", "splunk", "opsx", "wazuh")
LINUX_PATHS = ["/etc/systemd/system", "/etc/cron.d", "/etc/crontab", "/var/spool/cron", "/etc/sysctl.d", "/etc/security/limits.d",
               "/etc/logrotate.d", "/etc/profile.d", "/etc/default"]
AGENT_KEY = os.path.join(STATE, "agent-key.pem")


def job_id(a):
    job = str(a.get("job") or "")
    if not re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", job):
        fail("job must be an OpsX job id", "refused")
    return job


def jdir(job, *rest):
    return os.path.join(JOBS, job, *rest)


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, separators=(",", ":"), sort_keys=True)
    os.replace(tmp, path)


def set_state(job, **kw):
    p = jdir(job, "state.json")
    st = read_json(p, {}) or {}
    st.update(kw)
    st["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write_json(p, st)
    return st


def signing_pem(conf):
    key = (conf.get("SIGNING_KEY") or "").strip()
    if not key:
        fail("exports aren't enabled on this server: recovery.conf has no SIGNING_KEY. Run the agent install again with the command OpsX shows.", "not_set_up")
    try:
        der = base64.b64decode(key, validate=True)
    except (ValueError, TypeError):
        fail("SIGNING_KEY in recovery.conf isn't base64", "not_set_up")
    b64 = base64.b64encode(der).decode("ascii")
    return "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))


def verify_signature(conf, payload, sig_b64, where):
    """True when OpsX's key signed `payload` (bytes). OpenSSL 3: pkeyutl -verify -rawin (Ed25519)."""
    pem = signing_pem(conf)
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except (ValueError, TypeError):
        return False
    os.makedirs(where, mode=0o700, exist_ok=True)
    files = {}
    for name, data in (("key.pem", pem.encode()), ("payload", payload), ("sig", sig)):
        p = os.path.join(where, ".verify." + name)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        files[name] = p
    rc, _ = run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", files["key.pem"], "-rawin", "-in", files["payload"], "-sigfile", files["sig"]], 20)
    for p in files.values():
        try:
            os.remove(p)
        except OSError:
            pass
    return rc == 0


def allowed_stores(conf):
    return [s.strip() for s in (conf.get("STORES") or "").split(",") if s.strip()]


def store_allowed(conf, store):
    """One application's Restic repository in the bucket recovery.conf names (STORES s3:<bucket>); AWS's S3 endpoints only,
    unless root set another S3-compatible endpoint in recovery.conf (S3_ENDPOINT, e.g. tests)."""
    if store.get("kind") != "s3":
        return "this agent backs up to S3 only (package exports were retired)"
    host = r"s3\.[a-z0-9-]+\.amazonaws\.com"
    if (conf.get("S3_ENDPOINT") or "").strip():
        host = "(?:%s|%s)" % (host, re.escape(conf["S3_ENDPOINT"].strip().rstrip("/")))
    m = re.match(r"^s3:%s/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/repos/[0-9a-f-]{36}/[0-9a-f-]{36}/[a-z0-9][a-z0-9._-]{0,62}$" % host, str(store.get("repo") or ""))
    if not m:
        return "the S3 repository address isn't one OpsX makes"
    if "s3:" + m.group(1) not in allowed_stores(conf):
        return "the bucket %s isn't an allowed store in recovery.conf: run OpsX's connection command again" % m.group(1)
    sealed = store.get("sealed")
    if not isinstance(sealed, list) or not sealed or not all(isinstance(x, str) and re.match(r"^[A-Za-z0-9+/=]{16,1024}$", x) for x in sealed):
        return "the plan carries no sealed S3 session"
    return None


def in_scope(conf, p):
    p = os.path.normpath(p)
    if not p.startswith("/"):
        return "%s isn't an absolute path" % p
    if any(under(p, d) for d in conf["DENY"]):
        return "%s is denied in recovery.conf" % p
    if not any(under(p, r) for r in conf["ROOTS"]):
        return "%s is outside the roots allowed in recovery.conf" % p
    return None


def check_plan(plan, job, conf):
    if plan.get("format") != "opsx-plan/1" or plan.get("kind") != "export" or plan.get("job") != job:
        fail("the plan isn't an OpsX backup plan for job %s" % job, "refused")
    if plan.get("host") != socket.gethostname():
        fail("the plan is for %s, this server is %s" % (plan.get("host"), socket.gethostname()), "refused")
    try:
        exp = time.mktime(time.strptime(plan.get("expiresAt", ""), "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    except ValueError:
        fail("the plan has no valid expiry", "refused")
    if exp < time.time():
        fail("the plan expired at %s; ask OpsX for a new one" % plan.get("expiresAt"), "refused")
    if plan.get("recipients") or plan.get("encryption") != "restic":
        fail("a plan to S3 is encrypted by Restic: it holds no age recipients", "refused")
    why = store_allowed(conf, plan.get("store") or {})
    if why:
        fail(why, "refused")
    comps = plan.get("components")
    if not isinstance(comps, list) or not comps:
        fail("the plan has no components", "refused")
    names = set()
    for c in comps:
        if c.get("adapter") not in ADAPTER_NAMES or not re.match(r"^[a-z0-9][a-z0-9._-]{0,60}$", str(c.get("name", ""))) or c["name"] in names:
            fail("component %r isn't valid" % c.get("name"), "refused")
        names.add(c["name"])
        for p in list(c.get("paths") or []) + list(c.get("binds") or []) + [v.get("mountpoint") for v in c.get("volumes") or [] if isinstance(v, dict)]:
            if p:
                why = in_scope(conf, p)
                if why:
                    fail("component %s: %s" % (c["name"], why), "refused")
        # Splunk's own PostgreSQL tools run only from inside that Splunk installation.
        for b in c.get("bundled") or []:
            bd = b.get("binDir") if isinstance(b, dict) else None
            if bd and not (c.get("home") and under(os.path.realpath(bd), os.path.realpath(c["home"]))):
                fail("component %s: the PostgreSQL tools must be inside %s" % (c["name"], c.get("home")), "refused")


# ---- This server's key: secrets from OpsX are encrypted to it ---------------------------------------------------------------

def agent_public_key():
    """The public half of this server's own key (base64 of the SPKI DER), made on first use (RSA 3072, root-only)."""
    try:
        if not os.path.exists(AGENT_KEY):
            os.makedirs(STATE, mode=0o700, exist_ok=True)
            tmp = AGENT_KEY + ".tmp"
            old = os.umask(0o077)
            try:
                rc, txt = run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", tmp], 60)
            finally:
                os.umask(old)
            if rc != 0:
                return None
            os.replace(tmp, AGENT_KEY)
        p = subprocess.run(["openssl", "pkey", "-in", AGENT_KEY, "-pubout", "-outform", "DER"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=RUN_ENV, timeout=20)
        return base64.b64encode(p.stdout).decode("ascii") if p.returncode == 0 and p.stdout else None
    except (OSError, subprocess.SubprocessError):
        return None


def unseal(chunks):
    """The JSON OpsX encrypted to this server's key: each chunk RSA-OAEP (SHA-256), decrypted by openssl through stdin."""
    out_b = b""
    for c in chunks:
        p = subprocess.run(["openssl", "pkeyutl", "-decrypt", "-inkey", AGENT_KEY, "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                            "-pkeyopt", "rsa_mgf1_md:sha256"], input=base64.b64decode(c), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=RUN_ENV, timeout=20)
        if p.returncode != 0:
            raise ValueError("the plan's secrets aren't for this server's key (was the agent reinstalled? OpsX asks for its key again)")
        out_b += p.stdout
    return json.loads(out_b.decode("utf-8"))


def write_secret(job, secret):
    """The decrypted session and password for this job only, root-only, removed with the job (cleanup)."""
    aws = secret.get("aws") or {}
    if not all(isinstance(aws.get(k), str) and aws[k] for k in ("accessKeyId", "secretAccessKey", "sessionToken", "region")):
        raise ValueError("the sealed secret holds no S3 session")
    have = read_json(jdir(job, "secret.json"), {}) or {}
    have.update({k: v for k, v in secret.items() if v})
    write_json(jdir(job, "secret.json"), have)


def v_prepare(a, conf):
    """One chunk of a signed plan: {job, seq, of, data}; the last call adds {sig}. Nothing runs until `start`."""
    job = job_id(a)
    seq, of, data = a.get("seq"), a.get("of"), a.get("data")
    if not isinstance(seq, int) or not isinstance(of, int) or not 0 <= seq < of <= 64 or not isinstance(data, str):
        fail("prepare needs seq, of and data", "refused")
    d = jdir(job)
    st = read_json(os.path.join(d, "state.json"), {}) or {}
    if st.get("state") in ("running",):
        fail("job %s is running" % job, "refused")
    os.makedirs(os.path.join(d, "chunks"), mode=0o700, exist_ok=True)
    try:
        raw = base64.b64decode(data, validate=True)
    except (ValueError, TypeError):
        fail("data isn't base64", "refused")
    with open(os.path.join(d, "chunks", "%02d" % seq), "wb") as f:
        f.write(raw)
    have = sorted(os.listdir(os.path.join(d, "chunks")))
    if not a.get("sig") or len(have) < of:
        out({"job": job, "received": len(have), "of": of})
    payload = b"".join(open(os.path.join(d, "chunks", "%02d" % i), "rb").read() for i in range(of))
    if not verify_signature(conf, payload, a["sig"], d):
        shutil.rmtree(os.path.join(d, "chunks"), ignore_errors=True)
        fail("the plan's signature doesn't match OpsX's key in recovery.conf: refused", "refused")
    try:
        plan = json.loads(payload.decode("utf-8"))
    except ValueError:
        fail("the plan isn't JSON", "refused")
    check_plan(plan, job, conf)
    shutil.rmtree(os.path.join(d, "chunks"), ignore_errors=True)
    try:
        write_secret(job, unseal(plan["store"]["sealed"]))
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        fail(str(e)[:300], "refused")
    write_json(os.path.join(d, "plan.json"), plan)  # the secrets stay sealed in it
    checks = preflight(plan, conf)
    st = set_state(job, kind="export", state="prepared", plan=plan.get("package") or plan.get("job"), checks=checks, error=None)
    out({"job": job, "prepared": True, "checks": checks, "ok": all(c["ok"] for c in checks)})


def v_renew(a, conf):
    """A fresh S3 session for a running or resumed backup: {job, sealed, sig}, signed by OpsX over "job\nchunk\nchunk…"."""
    job = job_id(a)
    sealed = a.get("sealed")
    if not os.path.exists(jdir(job, "plan.json")) or not isinstance(sealed, list) or not sealed or not all(isinstance(x, str) for x in sealed):
        fail("renew needs a prepared job and a sealed session", "refused")
    if not verify_signature(conf, ("%s\n%s" % (job, "\n".join(sealed))).encode("utf-8"), str(a.get("sig") or ""), jdir(job)):
        fail("the session isn't signed by OpsX's key in recovery.conf: refused", "refused")
    try:
        secret = unseal(sealed)
        write_secret(job, secret)
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        fail(str(e)[:300], "refused")
    out({"job": job, "renewed": True, "expiration": (secret.get("aws") or {}).get("expiration")})


def preflight(plan, conf):
    res = []
    for t in ("tar", "openssl"):
        res.append({"name": t, "ok": bool(shutil.which(t, path=RUN_ENV["PATH"])), "detail": "" if shutil.which(t, path=RUN_ENV["PATH"]) else "not installed (apt/dnf install %s)" % t})
    try:
        exe = ensure_restic(plan.get("restic") or {})
        res.append({"name": "restic", "ok": True, "detail": exe})
    except OSError as e:
        res.append({"name": "restic", "ok": False, "detail": str(e)[:300]})
    try:
        sv = os.statvfs(STATE)
        free = sv.f_bavail * sv.f_frsize
    except OSError:
        free = 0
    need = 256 << 20  # Restic's cache and small documents; backup data is never staged on this server
    res.append({"name": "space in %s" % STATE, "ok": free >= need, "detail": "%d MiB free, %d MiB needed" % (free >> 20, need >> 20)})
    return res


def v_start(a, conf):
    job = job_id(a)
    st = read_json(jdir(job, "state.json"))
    if not st or not os.path.exists(jdir(job, "plan.json")):
        fail("job %s isn't prepared" % job, "refused")
    if st.get("state") == "running" and running(job):
        fail("job %s is already running" % job, "refused")
    if st.get("state") == "done":
        fail("job %s is finished" % job, "refused")
    if st.get("checks") and not all(c["ok"] for c in st["checks"]):
        fail("the checks before the job failed: %s" % "; ".join("%s: %s" % (c["name"], c["detail"]) for c in st["checks"] if not c["ok"]), "refused")
    phase = a.get("phase", st.get("nextPhase", 1))
    if not isinstance(phase, int) or phase < 1 or phase > 2:
        fail("phase must be 1 or 2", "refused")
    try:
        os.remove(jdir(job, "cancel"))
    except OSError:
        pass
    set_state(job, state="running", phase=phase, error=None, startedAt=st.get("startedAt") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    log = open(jdir(job, "job.log"), "ab")
    arg = base64.urlsafe_b64encode(json.dumps({"job": job, "phase": phase}).encode()).decode().rstrip("=")
    subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "_run", arg],
                     stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=RUN_ENV, cwd="/", start_new_session=True, close_fds=True)
    out({"job": job, "started": True, "phase": phase})


def running(job):
    try:
        f = open(jdir(job, "run.lock"), "a")
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(f, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    except OSError:
        return False


def v_status(a, _conf):
    job = job_id(a)
    st = read_json(jdir(job, "state.json"))
    if not st:
        fail("no job %s on this server" % job, "refused")
    fresh = time.time() - os.path.getmtime(jdir(job, "state.json")) < 30  # a job that just started may not hold its lock yet
    if st.get("state") == "running" and not fresh and not running(job):
        st = set_state(job, state="interrupted", error=st.get("error") or "the job stopped without finishing (agent restart or reboot); start it again to resume")
    res = {k: v for k, v in st.items() if k not in ("index", "report")}
    big = st.get("index") or st.get("report")
    if big is not None:
        blob = base64.b64encode(zlib.compress(json.dumps(big, separators=(",", ":")).encode(), 9)).decode()
        if len(blob) < BUDGET - 3000:
            res["indexZ" if st.get("index") else "reportZ"] = blob
        else:
            res["tooLarge"] = True
    out(res)


def v_cancel(a, _conf):
    job = job_id(a)
    if not os.path.isdir(jdir(job)):
        fail("no job %s on this server" % job, "refused")
    open(jdir(job, "cancel"), "w").close()
    st = read_json(jdir(job, "state.json"), {}) or {}
    if st.get("state") != "running" or not running(job):
        set_state(job, state="cancelled")
    out({"job": job, "cancelling": True})


def v_cleanup(a, _conf):
    job = job_id(a)
    if running(job):
        fail("job %s is still running: cancel it first" % job, "refused")
    shutil.rmtree(jdir(job), ignore_errors=True)
    out({"job": job, "removed": True})


# ---- Restic --------------------------------------------------------------------------------------------------------------

RESTIC_DIR = os.path.join(STATE, "bin")


def restic_bin(want):
    """The pinned Restic this agent downloaded (want = {version}), or any downloaded one when want is None."""
    try:
        have = sorted(e.name for e in os.scandir(RESTIC_DIR) if e.name.startswith("restic-") and not e.name.endswith(".tmp"))
    except OSError:
        return None
    if want is None:
        return os.path.join(RESTIC_DIR, have[-1]) if have else None
    name = "restic-%s" % want.get("version")
    return os.path.join(RESTIC_DIR, name) if name in have else None


def ensure_restic(want):
    """Downloads the Restic release OpsX pinned (its .bz2's SHA-256 is in the signed plan), once per version."""
    import bz2
    import urllib.request
    v, url, sha = str(want.get("version") or ""), str(want.get("url") or ""), str(want.get("sha256") or "")
    if not re.match(r"^\d+\.\d+\.\d+$", v) or not re.match(r"^https://github\.com/restic/restic/releases/download/v[0-9.]+/restic_[0-9.]+_linux_(amd64|arm64)\.bz2$", url) or not re.match(r"^[0-9a-f]{64}$", sha):
        raise OSError("the plan names no valid Restic release")
    have = restic_bin(want)
    if have:
        return have
    os.makedirs(RESTIC_DIR, mode=0o700, exist_ok=True)
    try:
        with urllib.request.urlopen(url, timeout=120) as r:
            data = r.read(64 << 20)
    except Exception as e:
        raise OSError("couldn't download Restic %s from github.com: %s (this server needs HTTPS to github.com once)" % (v, e))
    if hashlib.sha256(data).hexdigest() != sha:
        raise OSError("the Restic download doesn't match its pinned SHA-256: not used")
    dst = os.path.join(RESTIC_DIR, "restic-" + v)
    with open(dst + ".tmp", "wb") as f:
        f.write(bz2.decompress(data))
    os.chmod(dst + ".tmp", 0o700)
    os.replace(dst + ".tmp", dst)
    rc, txt = run([dst, "version"], 20)
    if rc != 0 or v not in txt:
        os.remove(dst)
        raise OSError("the downloaded Restic doesn't run here: %s" % txt.strip()[-200:])
    return dst


class CredServer:
    """Restic's S3 session, served on 127.0.0.1 only and to Restic only (a random token), from this job's secret file:
    Restic fetches it again once it expires, so a session `renew` brought in is used without restarting the backup."""

    def __init__(self, job):
        import http.server
        import secrets
        import threading
        path, token = jdir(job, "secret.json"), secrets.token_hex(24)
        self.token = token

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get("Authorization") != token:
                    self.send_response(403)
                    self.end_headers()
                    return
                a = (read_json(path, {}) or {}).get("aws") or {}
                body = json.dumps({"AccessKeyId": a.get("accessKeyId"), "SecretAccessKey": a.get("secretAccessKey"), "Token": a.get("sessionToken"),
                                   "Expiration": a.get("expiration")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/creds" % self.srv.server_port


def restic_env(job, plan, cred):
    secret = read_json(jdir(job, "secret.json"), {}) or {}
    cache = os.path.join(STATE, "restic-cache")
    os.makedirs(cache, mode=0o700, exist_ok=True)
    return dict(RUN_ENV, HOME=STATE, RESTIC_REPOSITORY=plan["store"]["repo"], RESTIC_PASSWORD=secret.get("password") or "", RESTIC_CACHE_DIR=cache,
                AWS_CONTAINER_CREDENTIALS_FULL_URI=cred.url, AWS_CONTAINER_AUTHORIZATION_TOKEN=cred.token,
                AWS_DEFAULT_REGION=(secret.get("aws") or {}).get("region") or "us-east-1")


def stop_leftovers(exe, job_tag):
    """Restic processes an interrupted run of this job left behind (orphans of a killed agent) are stopped before the run
    resumes: else they keep uploading next to it and hold the repository's lock."""
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                argv = f.read().decode("utf-8", "replace").split("\0")
        except OSError:
            continue
        if argv and argv[0] == exe and job_tag in argv:
            try:
                os.kill(int(pid), signal.SIGTERM)
            except OSError:
                pass
    time.sleep(1)


class S3Store:
    """put/put_bytes like the other stores, each as one Restic snapshot of a single file (stdin)."""

    def __init__(self, job, plan, cred):
        self.plan = plan
        self.exe = ensure_restic(plan.get("restic") or {})
        self.env = restic_env(job, plan, cred)
        self.tags = ["opsx-job=%s" % plan["job"]] + (["opsx-app=%s" % plan["appSlug"]] if plan.get("appSlug") else []) + (["opsx-type=%s" % plan["backupType"]] if plan.get("backupType") else [])
        self.snapshots = {}
        stop_leftovers(self.exe, self.tags[0])
        # Stale locks only (a killed backup's on this host, or older than 30 min); a live backup's lock stays.
        subprocess.run([self.exe, "unlock"], env=self.env, cwd="/", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False)

    def start(self, filename):
        """A Restic process reading one file from stdin; its JSON output goes to a file (a full pipe would stall it)."""
        out_f, err_f = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        # --retry-lock: OpsX's upkeep (forget, prune) holds the repository briefly; wait for it rather than fail.
        argv = [self.exe, "backup", "--retry-lock", "3m", "--stdin", "--stdin-filename", filename, "--json", "--host", self.plan.get("host") or socket.gethostname()]
        for t in self.tags:
            argv += ["--tag", t]
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=out_f, stderr=err_f, env=self.env, cwd="/")
        p.out_f, p.err_f = out_f, err_f
        return p

    def finish(self, p, filename):
        try:
            p.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        rc = p.wait()
        p.out_f.seek(0)
        p.err_f.seek(0)
        out = p.out_f.read().decode("utf-8", "replace")
        err = p.err_f.read().decode("utf-8", "replace")
        summary = None
        for line in reversed(out.strip().splitlines()):
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if j.get("message_type") == "summary":
                summary = j
                break
        if rc != 0 or not summary:
            raise OSError("restic couldn't store %s (exit %s): %s" % (filename, rc, (err.strip() or out.strip())[-300:]))
        self.snapshots[filename] = summary.get("snapshot_id")
        return {"snapshot": summary.get("snapshot_id"), "dataAdded": summary.get("data_added", 0), "dataAddedPacked": summary.get("data_added_packed")}

    def put_bytes(self, name, data):
        filename = name.replace("/", "__")
        p = self.start(filename)
        p.stdin.write(data)
        return self.finish(p, filename)

    def put(self, name, src):
        with open(src, "rb") as f:
            r = self.put_bytes(name, f.read())
        os.remove(src)
        return r

    def has(self, name, size):
        return False

    def local(self):
        return False


def hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class Cancelled(Exception):
    pass


def popen(argv, user=None, stdin=None, env_extra=None):
    exe = shutil.which(argv[0], path=RUN_ENV["PATH"]) if not argv[0].startswith("/") else argv[0]
    if not exe:
        raise OSError("%s isn't installed" % argv[0])
    pre, env = None, dict(RUN_ENV, **(env_extra or {}))
    if user and user != "root":
        pw = pwd.getpwnam(user)
        env["HOME"] = pw.pw_dir

        def pre():
            os.setgroups(os.getgrouplist(pw.pw_name, pw.pw_gid))
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
    return subprocess.Popen([exe] + list(argv[1:]), stdin=stdin if stdin is not None else subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, preexec_fn=pre, env=env, cwd="/")


# Read-back checks while a stream passes (fixed commands, no input from the plan): a tar stream is listed back (its member
# count), a database dump's whole content is read. Other streams are checked by Restic itself, chunk by chunk.
TAR_CHECK = ["bash", "-c", "set -o pipefail; tar -tf - | wc -l"]
ZSTD_CHECK = None
# Reads the whole dump (not only its table of contents) and counts its entries; the script output goes nowhere.
PG_LIST_CHECK = ["bash", "-c", "set -o pipefail; pg_restore -f - | awk '/^-- Name: /{n++} END{print n+0}'"]
# mysqldump writes "-- Dump completed" as its very last line only when it finished without an error.
MYSQL_CHECK = ["bash", "-c", "tail -c 300 | grep -q -- '-- Dump completed'"]
# pg_dumpall's script ends with this line only when it finished.
PGALL_CHECK = ["bash", "-c", "tail -c 300 | grep -q -- 'PostgreSQL database cluster dump complete'"]


def check_tool(check):
    """The program a check really needs (the bash wrappers need it, not bash)."""
    return "pg_restore" if check is PG_LIST_CHECK else "grep" if check in (MYSQL_CHECK, PGALL_CHECK) else "tar"


class Broken:
    """A checker that stopped reading early: the stream itself goes on; the check reports it failed."""

    def __init__(self, p):
        self.p = p


def finish_check(checker, check):
    if not check:
        return None
    if checker is None:
        return {"ok": None, "detail": "not checked: %s isn't installed here" % check_tool(check)}
    broken = isinstance(checker, Broken)
    p = checker.p if broken else checker
    try:
        p.stdin.close()
    except (BrokenPipeError, OSError):
        pass
    rc = p.wait()
    p.out_f.seek(0)
    p.err_f.seek(0)
    out = p.out_f.read().decode("utf-8", "replace").strip()
    err = p.err_f.read().decode("utf-8", "replace").strip()
    p.out_f.close()
    p.err_f.close()
    if check is PG_LIST_CHECK and "unsupported version" in err:
        return {"ok": None, "detail": "not checked: this server's pg_restore is older than the database that made the dump"}
    ok = rc == 0 and not broken
    res = {"ok": ok, "detail": "" if ok else (err[-200:] or "the check stopped reading early")}
    if ok and check in (TAR_CHECK, PG_LIST_CHECK):
        res["tocEntries" if check is PG_LIST_CHECK else "members"] = int(out.splitlines()[-1]) if out and out.splitlines()[-1].isdigit() else 0
    return res


class Runner:
    def __init__(self, job, plan, conf):
        self.job, self.plan, self.conf = job, plan, conf
        self.cred = CredServer(job)
        self.store = S3Store(job, plan, self.cred)
        self.staging = jdir(job, "staging")
        os.makedirs(self.staging, mode=0o700, exist_ok=True)
        # The lower of OpsX's rate and the server's own RATE_LIMIT (recovery.conf wins over anything OpsX asks).
        rates = [int(r) for r in (plan.get("rateLimit"), self.conf.get("RATE_LIMIT")) if r and int(r) > 0]
        self.rate = min(rates) if rates else 0
        self.done = read_json(jdir(job, "done.json"), {"streams": {}}) or {"streams": {}}
        self.bytes_in = sum(s.get("bytes", 0) for s in self.done["streams"].values())
        self.t0 = time.time()
        self.sent_window = (time.time(), 0)

    def check_cancel(self, procs=()):
        if os.path.exists(jdir(self.job, "cancel")):
            for p in procs:
                try:
                    p.kill()
                except OSError:
                    pass
            raise Cancelled()

    def throttle(self, n):
        if not self.rate:
            return
        t, sent = self.sent_window
        sent += n
        should = sent / float(self.rate)
        el = time.time() - t
        if should > el:
            time.sleep(min(5, should - el))
        if time.time() - t > 10:
            self.sent_window = (time.time(), 0)
        else:
            self.sent_window = (t, sent)

    def progress(self, comp, stream):
        set_state(self.job, component=comp, stream=stream, bytesIn=self.bytes_in, rate=int(self.bytes_in / max(1.0, time.time() - self.t0)))

    def stream(self, comp, sname, src_procs, compression=None, meta=None, check=None):
        """The stream goes uncompressed into one Restic snapshot (Restic compresses and deduplicates); the same bytes pass
        through the read-back check. A stream that finished before (a resumed job) isn't sent again."""
        key = "%s/%s" % (comp, sname)
        prev = self.done["streams"].get(key)
        if prev and prev.get("complete"):
            for p in src_procs:
                try:
                    p.kill()
                except OSError:
                    pass
            return prev
        kind = (meta or {}).get("kind", "tar")
        ext = {"tar": ".tar", "docker_volume": ".tar", "docker_image": ".tar", "pg_dump": ".dump", "pg_globals": ".sql", "pg_dumpall": ".sql", "mysqldump": ".sql"}.get(kind, ".bin")
        filename = "%s.%s%s" % (comp, sname, ext)
        if kind == "docker_image":
            check = TAR_CHECK
        src = src_procs[-1].stdout
        checker = None
        if check and shutil.which(check_tool(check), path=RUN_ENV["PATH"]):
            # Output to files, not pipes: a full pipe would stop the checker reading and stall the stream.
            out_f, err_f = tempfile.TemporaryFile(), tempfile.TemporaryFile()
            checker = subprocess.Popen(check, stdin=subprocess.PIPE, stdout=out_f, stderr=err_f, env=RUN_ENV)
            checker.out_f, checker.err_f = out_f, err_f
        h = hashlib.sha256()
        rp = self.store.start(filename)
        total = 0
        while True:
            b = src.read(1 << 20)
            if not b:
                break
            h.update(b)
            try:
                rp.stdin.write(b)
            except BrokenPipeError:  # restic stopped: its own error is reported below; the source must not wait on a full pipe
                for p in src_procs:
                    try:
                        p.kill()
                    except OSError:
                        pass
                break
            if checker:
                try:
                    checker.stdin.write(b)
                except BrokenPipeError:
                    checker = Broken(checker)
            total += len(b)
            self.bytes_in += len(b)
            self.throttle(len(b))
            if total % (64 << 20) < (1 << 20):
                self.check_cancel(src_procs + [rp])
                self.progress(comp, sname)
        errs = []
        for p in src_procs:
            err = p.stderr.read().decode("utf-8", "replace") if p.stderr else ""
            errs.append((os.path.basename(str(p.args[0])), p.wait(), err.strip()[-300:]))
        # The source's own error says why (Restic would only say "no data read").
        for prog, rc, err in errs:
            if rc != 0 and not (prog == "tar" and rc == 1):
                try:
                    self.store.finish(rp, filename)
                except OSError:
                    pass
                raise OSError("%s failed (exit %s): %s" % (prog, rc, err or "no message"))
        stored = self.store.finish(rp, filename)
        entry = {"name": sname, "kind": kind, "compression": "restic", "bytes": total, "sha256": h.hexdigest(), "file": filename, "snapshot": stored["snapshot"],
                 "dataAdded": stored["dataAdded"], "meta": {k: v for k, v in (meta or {}).items() if k != "kind"}, "complete": True}
        warn = []
        for prog, rc, err in errs:
            if prog == "tar" and rc == 1:
                warn.append("some files changed while they were read (live copy): %s" % err[-160:])
            elif rc != 0:
                raise OSError("%s failed (exit %s): %s" % (prog, rc, err))
        entry["warnings"] = warn
        entry["check"] = finish_check(checker, check) if check else {"ok": None, "detail": "stored by Restic, which checks every chunk it writes"}
        self.done["streams"][key] = entry
        write_json(jdir(self.job, "done.json"), self.done)
        self.progress(comp, sname)
        return entry

    def zstd(self, procs):
        return procs  # Restic compresses; a compressed stream wouldn't deduplicate

    def files(self, comp, sname, paths, excludes, patterns=(), kind="files", meta=None):
        """Folders and files read by Restic itself into one snapshot. Unchanged files (same size, time and inode as in the
        last snapshot of the same paths) aren't read again, so a daily backup of a large, mostly unchanged tree reads only
        what changed; each file can be restored on its own. Files Restic couldn't read are named, never skipped silently.
        A part that finished before (a resumed job) isn't sent again."""
        key = "%s/%s" % (comp, sname)
        prev = self.done["streams"].get(key)
        if prev and prev.get("complete"):
            return prev
        paths = collapse(p for p in paths if os.path.lexists(p))
        if not paths:
            return None
        st = self.store
        argv = [st.exe, "backup", "--retry-lock", "3m", "--json", "--host", st.plan.get("host") or socket.gethostname()]
        for t in st.tags + ["opsx-part=%s.%s" % (comp, sname)]:
            argv += ["--tag", t]
        for e in excludes:
            if not any(under(p, e) for p in paths if "*" not in e):  # never exclude what was asked for
                argv += ["--exclude", e]
        for pat in patterns:
            argv += ["--exclude", pat]
        if self.rate:
            argv += ["--limit-upload", str(max(1, int(self.rate) // 1024))]
        argv += ["--"] + paths
        err_f = tempfile.TemporaryFile()
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err_f, env=st.env, cwd="/")
        summary, errors, done, last = None, [], 0, time.time()
        for line in p.stdout:
            try:
                j = json.loads(line)
            except ValueError:
                continue
            mt = j.get("message_type")
            if mt == "status":
                done = j.get("bytes_done") or done
                if time.time() - last > 5:
                    last = time.time()
                    self.check_cancel([p])
                    set_state(self.job, component=comp, stream=sname, bytesIn=self.bytes_in + done, rate=int((self.bytes_in + done) / max(1.0, time.time() - self.t0)),
                              filesDone=j.get("files_done"), filesTotal=j.get("total_files"), bytesTotal=j.get("total_bytes"))
            elif mt == "error":
                if len(errors) < 50:
                    errors.append({"item": j.get("item"), "error": ((j.get("error") or {}).get("message") or "")[:200], "during": j.get("during")})
            elif mt == "summary":
                summary = j
        rc = p.wait()
        err_f.seek(0)
        err = err_f.read().decode("utf-8", "replace").strip()
        if rc not in (0, 3) or not summary:  # 3: the snapshot was made, but some files couldn't be read
            raise OSError("restic couldn't back up %s (exit %s): %s" % (", ".join(paths)[:200], rc, err[-300:] or "no message"))
        if rc == 3 and not errors:
            errors.append({"item": None, "error": err[-200:] or "some files couldn't be read", "during": "archival"})
        total = summary.get("total_bytes_processed", 0)
        self.bytes_in += total
        ch = {k: summary.get(k, 0) for k in ("files_new", "files_changed", "files_unmodified")}
        entry = {"name": sname, "kind": kind, "compression": "restic", "bytes": total, "files": summary.get("total_files_processed", 0), "sha256": None,
                 "file": "%s.%s" % (comp, sname), "snapshot": summary.get("snapshot_id"), "dataAdded": summary.get("data_added", 0), "paths": paths,
                 "changes": ch, "meta": dict(meta or {}), "complete": True, "errors": errors, "warnings": []}
        entry["check"] = {"ok": not errors, "detail": "%d file(s): %d new, %d changed, %d unchanged (not read again)" % (
            entry["files"], ch["files_new"], ch["files_changed"], ch["files_unmodified"]) if not errors else "%d item(s) couldn't be read: %s" % (
            len(errors), "; ".join("%s (%s)" % (x["item"], x["error"]) for x in errors[:5]))}
        self.done["streams"][key] = entry
        write_json(jdir(self.job, "done.json"), self.done)
        self.progress(comp, sname)
        return entry

def excludes_for(plan, conf, extra=()):
    return sorted(set(conf["DENY"]) | {STATE} | set(OPSX_PLUMBING) | set(plan.get("exclude") or []) | set(extra))


def collapse(paths):
    """Paths without the ones already inside another (Restic would read them twice)."""
    res = []
    for p in sorted({os.path.normpath(x) for x in paths}):
        if not any(under(p, k) for k in res):
            res.append(p)
    return res


def capture(r, comp, phase):
    """Runs one component's capture for this phase. Returns its manifest entry."""
    plan, conf = r.plan, r.conf
    ad, name = comp["adapter"], comp["name"]
    ex = excludes_for(plan, conf, comp.get("exclude") or [])
    entry = {"name": name, "adapter": ad, "support": comp.get("support"), "paths": comp.get("paths") or [], "streams": [], "warnings": [],
             "consistency": comp.get("consistency") or "live", "restore": comp.get("restore") or {}}
    streams = entry["streams"]

    def add(s):
        if s:
            streams.append(s)
            entry["warnings"] += s.pop("warnings", [])

    if ad in ("files", "wazuh"):
        add(r.files(name, "files", comp["paths"], ex))
    elif ad == "linux":
        paths = [p for p in (comp.get("paths") or LINUX_PATHS) if os.path.lexists(p)]
        entry["paths"] = paths
        add(r.files(name, "settings", paths, ex))
        users, groups = users_groups(set(comp.get("users") or []))
        for u in users:
            try:
                u["group"] = grp.getgrgid(u["gid"]).gr_name
            except KeyError:
                pass
        entry["restore"] = {"users": users, "groups": groups}
    elif ad == "postgresql":
        own, port = comp.get("owner") or "postgres", comp.get("port")
        if comp.get("container"):
            c = comp["container"]
            user = comp.get("dbUser") or "postgres"
            add(r.stream(name, "dumpall", r.zstd([popen(["docker", "exec", c, "pg_dumpall", "-U", user])]), "zstd", {"kind": "pg_dumpall", "container": c}, check=PGALL_CHECK))
            entry["restore"] = {"container": c, "user": user}
        else:
            pa = ["-p", str(port)] if port else []
            add(r.stream(name, "globals", r.zstd([popen(["pg_dumpall", "--globals-only"] + pa, user=own)]), "zstd", {"kind": "pg_globals"}, check=ZSTD_CHECK))
            dbs = []
            for db in comp.get("databases") or []:
                rc, n = run(["psql", "-X", "-A", "-t", "-d", db] + pa + ["-c", "select count(*) from information_schema.tables where table_schema not in ('pg_catalog','information_schema')"], 30, as_user=own)
                dbs.append({"name": db, "tables": int(n.strip()) if rc == 0 and n.strip().isdigit() else None})
                add(r.stream(name, "db-" + re.sub(r"[^A-Za-z0-9_.-]", "_", db), [popen(["pg_dump", "-Fc", "-d", db] + pa, user=own)], None, {"kind": "pg_dump", "database": db}, check=PG_LIST_CHECK))
            rc, v = run(["pg_dump", "--version"], 10)
            entry["restore"] = {"owner": own, "port": port, "version": comp.get("version"), "databases": dbs, "pgDump": v.strip() if rc == 0 else None}
        entry["consistency"] = "application"
    elif ad == "mysql":
        flags = ["--all-databases", "--single-transaction", "--routines", "--events", "--triggers", "--hex-blob", "--quick"]
        if comp.get("container"):
            c = comp["container"]
            # The root password stays inside the container: read from its own environment by its own shell.
            cmd = 'p="${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}"; d=$(command -v mysqldump || command -v mariadb-dump); exec "$d" -uroot ${p:+-p"$p"} ' + " ".join(flags)
            add(r.stream(name, "dump", [popen(["docker", "exec", c, "sh", "-c", cmd])], None, {"kind": "mysqldump", "container": c}, check=MYSQL_CHECK))
            entry["restore"] = {"container": c}
        else:
            tool = shutil.which("mysqldump", path=RUN_ENV["PATH"]) or shutil.which("mariadb-dump", path=RUN_ENV["PATH"]) or "mysqldump"
            add(r.stream(name, "dump", [popen([tool] + (["--socket=" + comp["socket"]] if comp.get("socket") else []) + flags)], None, {"kind": "mysqldump"}, check=MYSQL_CHECK))
            entry["restore"] = {"version": comp.get("version"), "dataDir": comp.get("dataDir")}
        entry["consistency"] = "application (one transaction for InnoDB)"
    elif ad == "docker":
        if comp.get("paths"):
            add(r.files(name, "compose", comp["paths"], ex))
        if comp.get("binds"):  # host folders mounted into the containers (their data lives there, not in a volume)
            add(r.files(name, "binds", comp["binds"], ex))
        for v in comp.get("volumes") or []:
            mp = v["mountpoint"]
            if os.path.isdir(mp):
                add(r.files(name, "vol-" + re.sub(r"[^A-Za-z0-9_.-]", "_", v["name"]), [mp], [], kind="docker_volume", meta={"volume": v["name"]}))
        for im in comp.get("localImages") or []:
            ref = (im.get("tags") or [im["id"]])[0]
            add(r.stream(name, "img-" + re.sub(r"[^A-Za-z0-9_.-]", "_", ref)[:60], r.zstd([popen(["docker", "image", "save", ref])]), "zstd", {"kind": "docker_image", "ref": ref}, check=ZSTD_CHECK))
        entry["restore"] = {"projects": comp.get("projects") or [], "volumes": [v["name"] for v in comp.get("volumes") or []],
                            "localImages": comp.get("localImages") or [], "registryImages": comp.get("registryImages") or []}
    elif ad == "opsx":
        add(r.files(name, "deploy", comp["paths"], ex))
        if comp.get("dbContainer"):
            add(r.stream(name, "db-opsx", [popen(["docker", "exec", comp["dbContainer"], "pg_dump", "-U", comp.get("dbUser") or "opsx", "-d", comp.get("dbName") or "opsx", "-Fc"])],
                         None, {"kind": "pg_dump", "database": comp.get("dbName") or "opsx"}, check=PG_LIST_CHECK))
        entry["restore"] = {"deployDir": comp["paths"][0] if comp.get("paths") else None, "envIncluded": bool(comp.get("envIncluded"))}
        entry["consistency"] = "application"
    elif ad == "splunk":
        mode = comp.get("mode") or "live"
        if phase == 1:
            add(r.files(name, "pass1", comp["paths"], ex, patterns=["hot_*"] if mode in ("live-no-hot", "two-pass") else []))
            # Splunk's own PostgreSQL (Splunk 10): a dump with its own pg_dumpall over its socket, as its owner. A failure
            # doesn't stop the backup; the part is reported missing (with the reason) and the backup isn't complete.
            entry["embedded"] = []
            for b in comp.get("bundled") or []:
                if b.get("name") != "PostgreSQL":
                    continue
                res = {"name": "PostgreSQL", "dataDir": b.get("dataDir"), "ok": False}
                if not pg_running(b):
                    # Stopped: its files, copied with the rest of the installation, are a consistent copy on their own.
                    res.update(ok=True, stopped=True)
                elif not b.get("binDir") or not b.get("socketDir") or not b.get("port"):
                    res["why"] = "its pg_dumpall, socket or port wasn't found at discovery (run discovery again)"
                else:
                    login = pg_login(b, comp.get("home"))
                    if not login.get("ok"):
                        res["why"] = login.get("why") if login.get("kind") == "library" else "no login was accepted (%s)" % login.get("why")
                        res["kind"] = login.get("kind")
                    else:
                        res["databases"] = login.get("databases") or []
                        role, conn, env = login["user"], login["conn"], login["env"]
                        try:
                            s = r.stream(name, "embedded-postgres", [popen([os.path.join(b["binDir"], "pg_dumpall")] + conn + ["-U", role], user=b.get("owner"), env_extra=env)], None,
                                         {"kind": "pg_dumpall", "embedded": "PostgreSQL", "dataDir": b.get("dataDir")}, check=PGALL_CHECK)
                            add(s)
                            res.update(ok=s.get("check", {}).get("ok") is not False, role=role, file=s.get("file"))
                            if not res["ok"]:
                                res["why"] = s["check"].get("detail") or "the dump didn't finish"
                        except OSError as e:
                            res["why"] = str(e)[-300:]
                entry["embedded"].append(res)
        if phase == 2 and mode == "two-pass":
            add(r.files(name, "pass2", comp["paths"], ex))  # Splunk stopped: only what changed since pass 1 is read
        entry["consistency"] = {"live-no-hot": "immutable (warm and cold buckets; hot buckets left out)",
                                "live": "warm and cold buckets immutable; hot buckets copied while written (crash-consistent: Splunk repairs them at start)",
                                "two-pass": "stopped (pass 2 taken while Splunk was stopped)"}.get(mode, mode)
        rs = dict(comp.get("restore") or {})
        rs.update({"home": comp.get("home"), "owner": comp.get("owner"), "arch": os.uname().machine, "indexes": comp.get("indexes") or [],
                   "hotBucketsExcluded": mode == "live-no-hot", "embedded": entry.get("embedded") or []})
        ver = kv_file(os.path.join(comp.get("home") or "/opt/splunk", "etc", "splunk.version"))
        rs.update({"version": ver.get("VERSION") or rs.get("version"), "build": ver.get("BUILD"), "platform": ver.get("PLATFORM")})
        entry["restore"] = rs
    if phase == 1:
        entry["completeness"] = completeness(entry, comp)
    return entry


def completeness(entry, comp):
    """Was everything this application holds captured, and can each stream be read back? Checked on this server, before
    encryption; the result travels in the package (and its counts in the plain index)."""
    checks = []
    ad = entry["adapter"]
    for p in entry["paths"]:
        if ad in ("linux",):
            continue
        checks.append({"name": "%s present" % p, "ok": os.path.lexists(p), "detail": "" if os.path.lexists(p) else "missing when the backup ran"})
    for s in entry["streams"]:
        c = s.get("check")
        if c is None:
            continue
        detail = c.get("detail") or ("%d archive entries" % c["members"] if "members" in c else "%d table-of-contents entries" % c["tocEntries"] if "tocEntries" in c else "read back")
        if s.get("kind") in ("files", "docker_volume"):
            if not s.get("errors"):
                checks.append({"name": "%s stored" % s["name"], "ok": True, "detail": c.get("detail") or ""})
            continue
        checks.append({"name": "%s readable" % s["name"], "ok": c.get("ok") is not False, "detail": detail if c.get("ok") is not None else c.get("detail")})
    for s in entry["streams"]:
        if s.get("kind") in ("files", "docker_volume") and s.get("errors"):
            checks.append({"name": "every file read (%s)" % s["name"], "ok": False, "detail": s["check"]["detail"]})
    if ad == "splunk" and comp.get("scope") != "config":  # a configuration backup holds no index on purpose
        covered = entry["paths"]
        mode = comp.get("mode") or "live"
        hot_total = 0
        for i in (comp.get("indexes") or []):
            name = "index %s" % i.get("name")
            for label, p in (("home", i.get("homePath")), ("cold", i.get("coldPath"))):
                if not p:
                    continue
                exists = os.path.isdir(p)
                inside = any(under(p, c) for c in covered)
                if not exists:
                    # A disabled index (Splunk ships some, e.g. splunklogger) has no folder: nothing on disk to back up.
                    if i.get("disabled"):
                        checks.append({"name": "%s (%s)" % (name, label), "ok": True, "detail": "disabled in Splunk: no data on disk (%s doesn't exist)" % p})
                    else:
                        checks.append({"name": "%s (%s)" % (name, label), "ok": False, "detail": "enabled in Splunk, but its folder %s doesn't exist: an unmounted disk or a wrong path in indexes.conf" % p})
                    continue
                if not inside:
                    checks.append({"name": "%s (%s)" % (name, label), "ok": False, "detail": "its folder %s isn't in this backup's paths" % p})
                    continue
                counts = bucket_counts(p) or {}
                hot_total += counts.get("hot", 0)
                checks.append({"name": "%s (%s)" % (name, label), "ok": True, "detail": "%d warm/cold bucket(s)%s" % (
                    counts.get("warm", 0), ", %d hot" % counts["hot"] if counts.get("hot") else "")})
        if hot_total:
            left_out = mode in ("live-no-hot",)
            checks.append({"name": "hot buckets (newest events)", "ok": not left_out,
                           "detail": "%d hot bucket(s) left out: events since their last roll to warm are missing" % hot_total if left_out else
                           "%d hot bucket(s) copied while Splunk wrote them (crash-consistent: Splunk repairs them at start; the last seconds may be missing)" % hot_total
                           if mode == "live" else "%d hot bucket(s) copied with Splunk stopped (pass 2)" % hot_total})
        for e in entry.get("embedded") or []:
            dbs = e.get("databases") or []
            action = ("Action: the library isn't anywhere in the installation (a damaged or partial install?); meanwhile back up in maintenance (two-pass)"
                      if e.get("kind") == "library" else "Action: check its .pgpass next to its data folder, or back up in maintenance (two-pass)")
            checks.append({"name": "Splunk's PostgreSQL (%s)" % e.get("dataDir"), "ok": bool(e.get("ok")),
                           "detail": "not running: its files are in the backup as they are (consistent while it is stopped)" if e.get("stopped") else
                           "dumped with its own pg_dumpall as %s%s" % (e.get("role"), ": %d database(s), %s" % (len(dbs), ", ".join("%s (%d bytes)" % (d["name"], d["sizeBytes"]) for d in dbs[:8])) if dbs else "")
                           if e.get("ok") else
                           "not dumped: %s. Its files are in the backup but were copied while it ran (not a safe copy on their own). %s" % (e.get("why"), action)})
    if ad == "mysql":
        dumped = any(s.get("kind") == "mysqldump" for s in entry["streams"])
        checks.append({"name": "databases dumped (mysqldump)", "ok": dumped, "detail": "" if dumped else "no dump"})
    if ad == "postgresql" and not comp.get("container"):
        dumped = {(s.get("meta") or {}).get("database") for s in entry["streams"] if s.get("kind") == "pg_dump"}
        for db in comp.get("databases") or []:
            checks.append({"name": "database %s dumped" % db, "ok": db in dumped, "detail": "" if db in dumped else "no dump"})
    if ad == "docker":
        got = {(s.get("meta") or {}).get("volume") for s in entry["streams"] if s.get("kind") == "docker_volume"}
        for v in comp.get("volumes") or []:
            checks.append({"name": "volume %s" % v["name"], "ok": v["name"] in got, "detail": "" if v["name"] in got else "not captured"})
        for b in comp.get("binds") or []:
            checks.append({"name": "mounted folder %s" % b, "ok": os.path.lexists(b), "detail": "" if os.path.lexists(b) else "missing when the backup ran"})
    if not entry["streams"]:
        checks.append({"name": "something captured", "ok": False, "detail": "nothing was captured"})
    return {"ok": all(c["ok"] for c in checks), "checks": checks}


def run_export(job, phase, conf):
    global DEADLINE, SIZE_DEADLINE
    DEADLINE = SIZE_DEADLINE = float("inf")
    lock = open(jdir(job, "run.lock"), "a")
    fcntl.flock(lock, fcntl.LOCK_EX)
    plan = read_json(jdir(job, "plan.json"))
    r = Runner(job, plan, conf)
    st = read_json(jdir(job, "state.json"), {}) or {}
    entries = {e["name"]: e for e in (st.get("entries") or [])}
    try:
        if phase == 1:
            set_state(job, pass1StartedAt=st.get("pass1StartedAt") or time.time())
        for comp in plan["components"]:
            if phase == 2 and not (comp["adapter"] == "splunk" and comp.get("mode") == "two-pass"):
                continue
            set_state(job, component=comp["name"])
            e = capture(r, comp, phase)
            old = entries.get(comp["name"])
            if old and phase == 2:
                old["streams"] += e["streams"]
                old["consistency"] = e["consistency"]
                old["restore"] = e["restore"]
                old["completeness"] = completeness(old, comp)
            else:
                entries[comp["name"]] = e
            set_state(job, entries=list(entries.values()))
        needs_two = any(c["adapter"] == "splunk" and c.get("mode") == "two-pass" for c in plan["components"])
        if phase == 1 and needs_two:
            set_state(job, state="waiting", nextPhase=2, component=None,
                      note="pass 1 done: stop Splunk (the approved stop), then start phase 2 for the short copy")
            return
        index = finish(r, list(entries.values()))
        set_state(job, state="done", finishedAt=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), index=index, component=None)
        shutil.rmtree(r.staging, ignore_errors=True)
    except Cancelled:
        set_state(job, state="cancelled", error="cancelled by a person")
        shutil.rmtree(r.staging, ignore_errors=True)
    except Exception as e:  # kept for resume: finished streams are skipped next time
        set_state(job, state="failed", error="%s: %s" % (type(e).__name__, str(e)[:400]))


# ---- APPLICATION.md: what the backup holds and where it can be used -------------------------------------------------------

COMPAT = {
    "splunk": [("Another Linux, x86_64", "Yes, with the same Splunk version and build (below)."),
               ("Windows, x86_64", "Possible, not documented by Splunk as supported: install the same Splunk version on Windows, then copy etc/ and the "
                                   "index folders; rewrite absolute paths in indexes.conf; apps with Linux scripts or binaries won't run there."),
               ("Another CPU architecture (e.g. ARM)", "No for Splunk's own binaries; untested for index buckets.")],
    "postgresql": [("Any OS with PostgreSQL tools of the same or a newer major version", "Yes: pg_dump's custom format doesn't depend on the OS."),
                   ("An older PostgreSQL major version", "No: pg_restore needs the same or a newer version.")],
    "docker": [("Any host running Linux containers (Linux, or Docker Desktop with Linux containers)", "Yes: compose files, volumes (tar) and images (docker save)."),
               ("Windows containers", "No.")],
    "wazuh": [("Linux with the same Wazuh version installed", "Yes: configuration, rules, agent keys and alert logs."),
              ("Windows", "No: the Wazuh manager runs on Linux (check Wazuh's current documentation).")],
    "opsx": [("Linux with Docker", "Yes: the deploy folder and the database dump."), ("Windows", "No: OpsX runs as Linux containers.")],
    "files": [("Any OS", "Yes, as files. Linux owners, permissions, ACLs and symbolic links don't carry over to Windows."),
              ("The application inside", "Not verified by OpsX: see the platform-specific items.")],
    "linux": [("Linux", "Reference only: system settings and users to compare with the new server."), ("Windows", "Not applicable.")],
}


def platform_items(paths, limit=30000, seconds=30):
    """Files that tie the application to an OS: Linux (ELF) and Windows (MZ) binaries, scripts with a #! line, service
    units. Read locally (first bytes only) and listed in the encrypted documentation; nothing is sent anywhere."""
    found = {"linux binaries": [], "windows binaries": [], "scripts": [], "service units": []}
    n, until = 0, time.time() + seconds
    for top in paths:
        for base, ds, fs in os.walk(top):
            for f in fs:
                n += 1
                if n > limit or time.time() > until:
                    return found, True
                p = os.path.join(base, f)
                if f.endswith((".service", ".timer", ".socket")):
                    found["service units"].append(p)
                    continue
                try:
                    if not os.path.isfile(p) or os.path.islink(p):
                        continue
                    with open(p, "rb") as fh:
                        head = fh.read(64)
                        pe = False
                        if head[:2] == b"MZ" and len(head) == 64:  # a real Windows program has a PE header where MZ points
                            fh.seek(int.from_bytes(head[60:64], "little"))
                            pe = fh.read(4) == b"PE\0\0"
                except OSError:
                    continue
                if head[:4] == b"\x7fELF":
                    found["linux binaries"].append(p)
                elif pe:
                    found["windows binaries"].append(p)
                elif head[:2] == b"#!":
                    found["scripts"].append(p)
    return found, False


S3_READ = {
    "files": "restic restore {snap} --target /TARGET   (one file or folder: add --include <path>)",
    "docker_volume": "restic restore {snap} --target /TARGET, then copy into a new volume's folder",
    "tar": "sudo tar -x -p -f {f} -C /TARGET   (Windows 10+: tar -xf {f} -C D:\\target)",
    "docker_image": "docker load -i {f}",
    "pg_dump": "pg_restore --list {f}   (then pg_restore -d <database> {f})",
    "pg_globals": "psql -f {f}   (roles and tablespaces)",
    "pg_dumpall": "psql -f {f}",
}


def app_doc_s3(manifest, repo):
    """APPLICATION.md of a backup in S3: every file is its own Restic snapshot; Restic (Linux, macOS, Windows) reads them."""
    src = manifest["source"]
    L = ["# %s" % manifest["package"], "",
         "Made by OpsX on %s from **%s** (%s, %s). Stored in S3 by Restic (encrypted, compressed, deduplicated):" % (
             manifest["createdAt"], src.get("hostname"), (src.get("os") or {}).get("name"), src.get("arch")),
         "`%s`. Each file below is one snapshot. This document is generated from what was captured; nothing in it is guessed." % repo, "",
         "Retrieve with Restic and your own AWS access, or the retrieval command OpsX makes (it needs no OpsX afterwards). The repository"
         " password is in OpsX and escrowed under escrow/ in the bucket, encrypted to your recovery keys:", "",
         "```", "export RESTIC_REPOSITORY='%s' RESTIC_PASSWORD='<password>'" % repo, "restic snapshots --tag opsx-job=%s" % manifest["id"],
         "restic dump <snapshot> /<file> > <file>      # one file", "```", ""]
    for e in manifest["components"]:
        r = e.get("restore") or {}
        L += ["## %s (%s)" % (e["name"], e["adapter"]), "",
              "- Support: %s · consistency: %s · size: %d bytes" % (e.get("support") or "?", e.get("consistency"), e.get("bytes") or 0)]
        if r.get("version"):
            L.append("- Version: %s%s%s" % (r["version"], " build %s" % r["build"] if r.get("build") else "", " (%s)" % r["platform"] if r.get("platform") else ""))
        if e["adapter"] == "splunk":
            L.append("- SPLUNK_HOME: %s, owner %s, architecture %s%s" % (r.get("home"), r.get("owner"), r.get("arch"),
                     "; hot buckets left out (no downtime): the newest events are missing" if r.get("hotBucketsExcluded") else ""))
            for i in r.get("indexes") or []:
                L.append("  - index `%s`: %s%s" % (i.get("name"), i.get("homePath"), " · cold %s" % i["coldPath"] if i.get("coldPath") else ""))
        for db in r.get("databases") or []:
            L.append("- Database `%s`: %s tables" % (db["name"], db.get("tables") if db.get("tables") is not None else "?"))
        for p in e.get("paths") or []:
            L.append("- Path: `%s`" % p)
        L += ["", "**Files**", ""]
        for s in e["streams"]:
            if s.get("sha256"):
                L.append("- `%s` (snapshot %s, %d bytes, SHA-256 %s): %s" % (s.get("file"), str(s.get("snapshot"))[:8], s.get("bytes") or 0, s.get("sha256"),
                                                                           S3_READ.get(s["kind"], S3_READ["tar"]).format(f=s.get("file"), snap=str(s.get("snapshot"))[:8])))
            else:
                L.append("- %s: snapshot %s, %d file(s), %d bytes from %s: %s" % (s.get("name"), str(s.get("snapshot"))[:8], s.get("files") or 0, s.get("bytes") or 0,
                                                                         ", ".join("`%s`" % p for p in s.get("paths") or []), S3_READ.get(s["kind"], S3_READ["files"]).format(snap=str(s.get("snapshot"))[:8], f=s.get("file"))))
        c = e.get("completeness") or {}
        if c.get("checks"):
            L += ["", "**Completeness** (checked when the backup ran): %s" % ("complete" if c.get("ok") else "NOT complete"), ""]
            L += ["- %s %s%s" % ("✓" if x["ok"] else "✗", x["name"], ": %s" % x["detail"] if x.get("detail") else "") for x in c["checks"]]
        if e["adapter"] not in ("postgresql", "linux"):
            items, partial = platform_items(e.get("paths") or [])
            if any(items.values()):
                L += ["", "**Platform-specific items**%s" % (" (scan stopped at its limit: more may exist)" if partial else ""), ""]
                L += ["- %d %s, e.g. %s" % (len(v), k, ", ".join("`%s`" % x for x in v[:8])) for k, v in items.items() if v]
        L += ["", "**Compatibility**", "", "| Destination | Can this be used? |", "|---|---|"]
        L += ["| %s | %s |" % row for row in COMPAT.get(e["adapter"], COMPAT["files"])]
        if e.get("warnings"):
            L += ["", "Notes from the backup:"] + ["- %s" % w for w in e["warnings"]]
        L.append("")
    sec = manifest.get("secrets") or []
    if sec:
        L += ["## Secrets", ""] + ["- `%s` (%s): %s" % (s["path"], s["class"], "INCLUDED" if s.get("included") else "not included") for s in sec] + [""]
    ex = [x for x in manifest.get("exclusions") or [] if not str(x.get("why", "")).startswith("not portable")]
    if ex:
        L += ["## Left out on purpose", ""] + ["- `%s`: %s" % (x["path"], x["why"]) for x in ex[:200]] + [""]
    L += ["## Checking it without OpsX", "", "`sha256sum` each restored dump against the SHA-256 above; `restic restore --verify` checks restored files; `restic check` checks the repository.",
          "", "The server this came from (operating system, packages, services, network, firewall) is described in SERVER.md, stored with this backup.", ""]
    return "\n".join(L)


def server_doc():
    """What a rebuild elsewhere needs to know about this server, as reference (never applied anywhere): OS, packages,
    services, users, schedules, network, firewall rules, disks. Read locally; stored encrypted with the backup."""
    facts = host_facts()
    fam = facts["os"]["family"]
    pk = packages(fam) or {}
    sv = services() or {}
    users, groups = users_groups(set())

    def out(argv, limit=20000):
        rc, txt = run(argv, 15)
        return (txt or "").strip()[:limit] if rc == 0 else None
    net = {"addresses": out(["ip", "-br", "addr"]), "routes": out(["ip", "route"]), "resolv": (read_text("/etc/resolv.conf", 4000) or "").strip()}
    fw = {"ufw": out(["ufw", "status", "verbose"]), "nftables": out(["nft", "list", "ruleset"]), "iptables": out(["iptables-save"])}
    data = {"format": "opsx-server/1", "host": facts, "packages": {"manager": pk.get("manager"), "count": pk.get("count"), "manual": pk.get("manual")},
            "services": {"running": [u["unit"] for u in sv.get("units", []) if u.get("sub") == "running"], "enabled": [u["unit"] for u in sv.get("units", []) if u.get("enabled")],
                         "custom": sv.get("custom", [])}, "units": unit_details(), "users": users, "groups": groups, "cron": cron(), "mounts": mounts(), "listening": listening(),
            "network": net, "firewall": fw, "notPortable": not_portable()}
    o = facts["os"]
    L = ["# Server %s" % facts["hostname"], "", "Reference for rebuilding on another server or provider: nothing here is applied automatically. Provider-specific",
         "settings (network interfaces, cloud agents, disk identifiers) belong to this machine and are listed as such.", "",
         "- System: %s · kernel %s · %s · %s CPU · %d MiB memory · provider %s" % (o.get("pretty"), facts["kernel"], facts["arch"], facts["cpus"],
                                                                                 (facts.get("memoryBytes") or 0) // 1048576, (facts.get("provider") or {}).get("name")),
         "- Time zone: %s" % facts.get("timezone"), "", "## Disks", ""]
    L += ["- %s %s: %s of %s used" % (m["target"], m["fstype"], m.get("usedBytes"), m.get("sizeBytes")) for m in data["mounts"]]
    L += ["", "## Installed by hand (%s, %s packages in all)" % (pk.get("manager"), pk.get("count")), "", ", ".join((pk.get("manual") or [])[:400]) or "—", ""]
    L += ["## Custom services", ""] + ["- %s: %s (folder %s, user %s)" % (u["unit"], u.get("program"), u.get("workingDir"), u.get("user")) for u in data["units"]] + [""]
    L += ["## Listening", ""] + ["- %s/%s on %s: %s" % (l["port"], l["proto"], l["address"], l.get("process")) for l in data["listening"] or []] + [""]
    L += ["## Users", ""] + ["- %s (uid %s, groups %s)" % (u["name"], u["uid"], ", ".join(u.get("groups") or [])) for u in users] + [""]
    for k, v in (("Network", net["addresses"]), ("Routes", net["routes"]), ("Firewall (ufw)", fw["ufw"]), ("Firewall (nftables)", fw["nftables"]), ("Firewall (iptables)", fw["iptables"])):
        if v:
            L += ["## %s" % k, "", "```", v, "```", ""]
    L += ["## Not portable", ""] + ["- %s: %s" % (n["path"], n["why"]) for n in data["notPortable"]] + [""]
    return data, "\n".join(L)


def checks_for_index(checks, limit=300):
    """Failed checks first and all of them; then passed ones until the limit (the index must fit in one status answer)."""
    bad = [c for c in checks if not c.get("ok")]
    good = [c for c in checks if c.get("ok")]
    return [{"name": c["name"][:200], "ok": bool(c.get("ok")), "detail": str(c.get("detail") or "")[:400]} for c in (bad + good)[:max(limit, len(bad))]]


def finish(r, entries):
    """manifest.json, APPLICATION.md and PACKAGE.json as snapshots too; the index (with every snapshot) goes back to OpsX."""
    plan = r.plan
    facts = host_facts()
    src = dict(facts)
    src["os"] = {"name": facts["os"]["pretty"], "id": facts["os"]["id"], "version": facts["os"]["version"], "family": facts["os"]["family"]}
    files = []
    for e in entries:
        e["bytes"] = sum(s.get("bytes", 0) for s in e["streams"])
        for s in e["streams"]:
            s.pop("complete", None)
            f = {"name": s["file"], "bytes": s["bytes"], "sha256": s["sha256"], "snapshot": s["snapshot"], "dataAdded": s.get("dataAdded", 0)}
            if not s.get("sha256"):  # folders and files read by Restic itself: restored with restic restore
                f.update(kind=s.get("kind"), files=s.get("files"), paths=s.get("paths"))
            files.append(f)
    manifest = {"format": "opsx-manifest/1", "package": plan["package"], "id": plan["job"], "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "agentVersion": VERSION, "source": src, "components": entries, "exclusions": plan.get("exclusions") or [],
                "secrets": plan.get("secrets") or [], "notPortable": plan.get("notPortable") or []}

    def put(name, data):
        got = r.store.put_bytes(name, data)
        files.append({"name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "snapshot": got["snapshot"], "dataAdded": got.get("dataAdded", 0)})

    put("manifest.json", json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    put("APPLICATION.md", app_doc_s3(manifest, plan["store"]["repo"]).encode("utf-8"))
    try:
        sdata, sdoc = server_doc()
        put("server.json", json.dumps(sdata, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8"))
        put("SERVER.md", sdoc.encode("utf-8"))
    except Exception as ex:  # the server description is reference: its failure doesn't fail the backup
        manifest.setdefault("notes", []).append("server description not made: %s" % str(ex)[:200])
    failed = [e["name"] for e in entries if not (e.get("completeness") or {}).get("ok", bool(e["streams"])) and e["adapter"] != "linux"]
    index = {"format": "opsx-backup/1", "package": plan["package"], "id": plan["job"], "createdAt": manifest["createdAt"], "server": plan.get("serverName") or facts["hostname"],
             "agentVersion": VERSION, "encryption": "restic", "compression": "restic", "backupType": plan.get("backupType"), "repository": plan["store"]["repo"],
             "state": "incomplete" if failed else "complete", "failed": failed, "signingKeyId": plan.get("signingKeyId"), "application": plan.get("application"),
             "components": [{"name": e["name"], "adapter": e["adapter"], "bytes": e["bytes"], "version": (e.get("restore") or {}).get("version"),
                             "complete": (e.get("completeness") or {}).get("ok"), "checks": len((e.get("completeness") or {}).get("checks") or []),
                             "checksPassed": len([c for c in (e.get("completeness") or {}).get("checks") or [] if c["ok"]]),
                             # What OpsX shows when someone investigates: every failed check in full, the passed ones up to a limit.
                             "completeness": {"ok": (e.get("completeness") or {}).get("ok"), "checks": checks_for_index((e.get("completeness") or {}).get("checks") or [])},
                             "consistency": e.get("consistency"), "warnings": (e.get("warnings") or [])[:10],
                             "embedded": [{k: x.get(k) for k in ("name", "dataDir", "ok", "why", "role")} for x in e.get("embedded") or []]} for e in entries],
             "files": sorted(files, key=lambda f: f["name"])}
    data = (json.dumps(index, indent=1, sort_keys=True) + "\n").encode("utf-8")
    r.store.put_bytes("PACKAGE.json", data)  # its own snapshot, so the backup describes itself in S3 too
    return {"raw": data.decode("utf-8"), "sha256": hashlib.sha256(data).hexdigest()}


VERBS = {"info": v_info, "discover": v_discover, "inventory": v_inventory, "prepare": v_prepare, "start": v_start, "status": v_status,
         "cancel": v_cancel, "cleanup": v_cleanup, "renew": v_renew}
INTERNAL = ("_run",)  # started by `start` itself, never reachable through the wrapper


def main():
    if len(sys.argv) != 3:
        fail("usage: recover.py <verb> <base64url-json>", "refused")
    verb, arg = sys.argv[1], sys.argv[2]
    if verb not in VERBS and verb not in INTERNAL:
        fail("unknown request", "refused")
    try:
        a = json.loads(base64.urlsafe_b64decode(arg + "=" * (-len(arg) % 4)).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        fail("the argument isn't base64url JSON", "refused")
    if not isinstance(a, dict):
        fail("the argument must be a JSON object", "refused")
    conf = read_conf()
    if verb in INTERNAL:
        run_export(job_id(a), int(a.get("phase") or 1), conf)
        return
    try:
        VERBS[verb](a, conf)
    except SystemExit:
        raise
    except Exception as e:  # report, never a stack trace with paths and values
        fail("%s: %s" % (type(e).__name__, str(e)[:200]))


if __name__ == "__main__":
    main()
