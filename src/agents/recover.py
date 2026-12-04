# OpsX recovery agent helper (ADR-0016). Started by /usr/local/bin/opsx-recover as root, with the system Python in
# isolated mode:  python3 -I recover.py <verb> <base64url-json>
# Verbs in this version: info | discover | inventory. The export verbs (prepare, start, status, cancel, cleanup) arrive
# with P6.3 and are refused until then.
# Discovery is READ-ONLY: it lists what is installed and where, measures sizes and reports what it couldn't read. It
# never returns file content: names, paths, sizes, versions and counts only. The one thing it writes is its own
# inventory file under /var/lib/opsx-recover (mode 600).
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
import socket
import stat
import subprocess
import sys
import time
import zlib

VERSION = "0.1.1"
MARK = "OPSXRC1 "
BUDGET = 22000  # characters; SSM keeps 24,000 of stdout
PAGE_BYTES = 11000  # compressed inventory bytes per "inventory" answer
CONF = "/etc/opsx/recovery.conf"
STATE = "/var/lib/opsx-recover"
if os.environ.get("OPSX_RECOVER_TEST") == "1":  # local tests only; the wrapper starts Python with an empty environment
    CONF = os.environ.get("OPSX_RECOVER_CONF", CONF)
    STATE = os.environ.get("OPSX_RECOVER_STATE", STATE)
ALWAYS_DENY = ["/proc", "/sys", "/dev", "/run"]
CONF_KEYS = {"ROOTS", "DENY", "STAGING_MAX", "RATE_LIMIT", "STORES", "SIGNING_KEY"}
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

def run(argv, timeout=20, as_user=None):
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
    env = dict(RUN_ENV)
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
        res.append({"proto": f[0], "address": addr, "port": port, "process": m.group(1) if m else None})
    return res[:200]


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
                r = os.stat("/proc/%s/root" % e.name)
                if (r.st_dev, r.st_ino) != (me.st_dev, me.st_ino):
                    continue
            exe = None
            try:
                exe = os.readlink("/proc/%s/exe" % e.name)
            except OSError:
                pass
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
        if host:  # Splunk Enterprise 10 ships and runs its own PostgreSQL: a part of Splunk, never an application of its own
            host["bundled"] = host.get("bundled", []) + [{"name": "PostgreSQL", "version": c["version"], "dataDir": d, "running": c["status"] == "online"}]
            host["warnings"].append("Splunk runs its own PostgreSQL %s in %s. Copying those files while Splunk runs isn't a safe backup: use Splunk's own backup for it." % (c["version"] or "(version unknown)", d))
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
        elif re.search(r"(^|/)splunk(/|:|$)", img):
            apps.append({"adapter": "docker", "name": "Splunk (container %s)" % c["name"], "support": "generic", "container": c["name"],
                         "running": c["state"] == "running", "volumes": volumes_of(c),
                         "binds": [m["source"] for m in c["mounts"] if m["type"] == "bind"][:20], "paths": [],
                         "warnings": ["Splunk in a container is captured through its Docker volumes for now; the Splunk-aware two-pass capture for containers comes with the Splunk adapter (P6.5)."]})
    return apps


def candidate_folders(claimed, measure_queue):
    """Folders that often hold application data no adapter knows: offered to the generic files adapter."""
    res = []

    def add(path, why, priority=3):
        if any(under(path, c) for c in claimed):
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
         "lastDiscovery": last, "verbs": ["info", "discover", "inventory"]})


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
    for key in ("sizes", "groups", "users", "cron", "mounts"):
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
    docker = docker_state(queue, secrets)
    apps += container_apps(docker)
    users, groups = users_groups({a.get("owner") for a in apps if a.get("owner")})
    find_secrets(users, secrets)
    claimed = [p["path"] for a in apps for p in a.get("paths", [])]
    candidates = candidate_folders(claimed, queue)
    inv = {
        "opsx_recover": 1, "agentVersion": VERSION, "format": 1, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": facts, "mounts": ms, "snapshots": snapshot_support(ms), "packages": packages(facts["os"]["family"]),
        "services": services(), "cron": cron(), "users": users, "groups": groups, "firewall": firewall(), "listening": listening(),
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


VERBS = {"info": v_info, "discover": v_discover, "inventory": v_inventory}
LATER = ("prepare", "start", "status", "cancel", "cleanup")


def main():
    if len(sys.argv) != 3:
        fail("usage: recover.py <verb> <base64url-json>", "refused")
    verb, arg = sys.argv[1], sys.argv[2]
    if verb in LATER:
        fail("'%s' isn't available in agent %s; exports arrive with the next agent version" % (verb, VERSION), "refused")
    if verb not in VERBS:
        fail("unknown request", "refused")
    try:
        a = json.loads(base64.urlsafe_b64decode(arg + "=" * (-len(arg) % 4)).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        fail("the argument isn't base64url JSON", "refused")
    if not isinstance(a, dict):
        fail("the argument must be a JSON object", "refused")
    conf = read_conf()
    try:
        VERBS[verb](a, conf)
    except SystemExit:
        raise
    except Exception as e:  # report, never a stack trace with paths and values
        fail("%s: %s" % (type(e).__name__, str(e)[:200]))


if __name__ == "__main__":
    main()
