# OpsX Splunk configuration reader helper (ADR-0014). Read-only. Started by /usr/local/bin/opsx-splunkconf with
# Splunk's own Python, as the Splunk user (never root):  python3 - <verb> <base64url-json>
# Read verbs: info | list | read | find | stat | btool | check. Paths are relative to SPLUNK_HOME and must resolve inside
# the allowed locations below; secret values are hidden here, on the server, before anything is printed.
# Write verbs (P4.4): stage | apply | restore, only when OPSX_CONF_WRITE=1, which only /usr/local/bin/opsx-splunkconf-apply
# sets; they change only etc/system/local/*.conf and etc/apps/<app>/local/*.conf, keep a backup, and write atomically.
# Output: one line "OPSXCONF1 <base64(zlib(json))>". Exit: 0 answered, 2 refused, 4 failed.
import base64
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
import zlib

MARK = "OPSXCONF1 "
HOME = os.path.realpath(os.environ.get("OPSX_SPLUNK_HOME") or "/opt/splunk")
BUDGET = int(os.environ.get("OPSX_CONF_BUDGET") or "22000")  # characters; SSM keeps 24,000 of stdout
CONFIG_ROOTS = [
    "etc/system/local", "etc/system/default", "etc/system/README", "etc/apps", "etc/users", "etc/deployment-apps",
    "etc/manager-apps", "etc/master-apps", "etc/peer-apps", "etc/slave-apps", "etc/shcluster",
]
LOG_ROOTS = ["var/log/splunk"]
FILES = ["etc/splunk.version", "etc/splunk-launch.conf"]
TEXT_EXT = (".conf", ".meta", ".spec", ".example", ".xml", ".json", ".txt", ".md", ".manifest", ".version")
LOG_FILE = re.compile(r"\.(log|txt)(\.\d{1,3})?$|\.log\.\d{1,3}$")
NO_READ_NAMES = {"splunk.secret", "passwords.conf", "passwd", ".htpasswd"}
NO_DIRS = {"auth", "certs", "cert", "keys", "ssl"}
NAME_OK = re.compile(r"^[A-Za-z0-9 ._@+=,~()\[\]-]{1,255}$")
CONF_OK = re.compile(r"^[a-z0-9_]{1,40}$")
APP_OK = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
STANZA_OK = re.compile(r"^[^\r\n\]\x00]{1,300}$")
SECRET_KEY = re.compile(
    r"(pass(word|wd|4symmkey|phrase|key)?$|password|passwd|pass4symmkey|secret|token|credential|private_?key|api_?key|"
    r"access_?key|auth_?key|sslpassword|bind_?dn_?password|clientcert_?password)", re.I)
NOT_SECRET_KEY = {"tokenizer", "passauth", "token_auth_enabled", "tokenauth"}
ENCRYPTED = re.compile(r"\$[0-9]\$[A-Za-z0-9+/=]{6,}")
PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
MAX_ENTRIES = 2000
MAX_HITS = 300
MAX_VISIT = 60000


class Refused(Exception):
    pass


def out(obj, code=0):
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sys.stdout.write(MARK + base64.b64encode(zlib.compress(raw, 9)).decode("ascii") + "\n")
    sys.stdout.flush()
    sys.exit(code)


def enc_len(obj):
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return len(MARK) + (len(zlib.compress(raw, 9)) + 2) // 3 * 4


# ---- Paths ---------------------------------------------------------------------------------------------------------

def real_roots():
    rs = []
    for r in CONFIG_ROOTS + LOG_ROOTS:
        p = os.path.join(HOME, r)
        if os.path.isdir(p):
            rs.append((r, os.path.realpath(p), "logs" if r in LOG_ROOTS else "config"))
    return rs


ROOTS = real_roots()
REAL_FILES = {os.path.realpath(os.path.join(HOME, f)): f for f in FILES}
ANCESTORS = {""}
for _r in CONFIG_ROOTS + LOG_ROOTS + FILES:
    _parts = _r.split("/")
    for _i in range(1, len(_parts)):
        ANCESTORS.add("/".join(_parts[:_i]))


def clean(rel):
    """A request path: relative to SPLUNK_HOME, plain segments, no '..'. Returns the normalized relative path."""
    if not isinstance(rel, str) or len(rel) > 1024 or "\x00" in rel:
        raise Refused("bad path")
    rel = rel.strip().strip("/")
    if rel == "":
        return ""
    parts = rel.split("/")
    for p in parts:
        if p in ("", ".", "..") or not NAME_OK.match(p):
            raise Refused("bad path segment")
    return "/".join(parts)


def root_of(real):
    """(root, kind) when a resolved path is inside an allowed location, else None."""
    for r, rp, kind in ROOTS:
        if real == rp or real.startswith(rp + os.sep):
            return r, kind
    if real in REAL_FILES:
        return REAL_FILES[real], "file"
    return None


def locate(rel):
    """Resolve a request path. Returns (rel, real, kind) where kind is 'ancestor', 'config', 'logs' or 'file'."""
    rel = clean(rel)
    if rel in ANCESTORS:
        real = os.path.realpath(os.path.join(HOME, rel)) if rel else HOME
        return rel, real, "ancestor"
    real = os.path.realpath(os.path.join(HOME, rel))
    hit = root_of(real)
    if not hit:
        raise Refused("outside the allowed Splunk locations")
    # The logical path must also start in an allowed location (no reaching one through an unrelated folder).
    if not any(rel == r or rel.startswith(r + "/") for r in CONFIG_ROOTS + LOG_ROOTS + FILES):
        raise Refused("outside the allowed Splunk locations")
    return rel, real, hit[1]


def real_rel(real):
    """Where a resolved path really is, as a path under its allowed location (for the protection checks)."""
    for r, rp, _k in ROOTS:
        if real == rp:
            return r
        if real.startswith(rp + os.sep):
            return r + "/" + real[len(rp) + 1:].replace(os.sep, "/")
    return REAL_FILES.get(real, "")


def protected_real(real, is_dir):
    """The same checks on where a link really points (a link may not lead into a protected folder or file)."""
    rr = real_rel(real)
    return protected(rr, os.path.basename(real), is_dir) if rr else None


def protected(rel, name, is_dir):
    """Why this entry may not be opened (None = fine)."""
    for seg in rel.split("/")[:-1] + ([name] if is_dir else []):
        if seg.startswith(".") or seg.lower() in NO_DIRS:
            return "protected folder"
    if is_dir:
        return None
    low = name.lower()
    if low in NO_READ_NAMES or "secret" in low or "private" in low:
        return "may hold secrets"
    return None


def readable_type(rel, name, kind):
    low = name.lower()
    if kind == "logs":
        return bool(LOG_FILE.search(low)) or low.endswith(TEXT_EXT)
    if kind == "file":
        return True
    if low.endswith(TEXT_EXT) or low in ("readme", "license", "app.manifest"):
        return True
    return False


def owner(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:
        return str(uid)


def entry(rel_dir, name, kind_dir):
    rel = (rel_dir + "/" + name) if rel_dir else name
    full = os.path.join(HOME, rel)
    try:
        ls = os.lstat(full)
    except OSError as e:
        return {"name": name, "path": rel, "type": "missing", "why": e.strerror}
    e = {"name": name, "path": rel, "size": ls.st_size, "mtime": int(ls.st_mtime), "mode": oct(stat.S_IMODE(ls.st_mode))[2:],
         "owner": owner(ls.st_uid)}
    link = stat.S_ISLNK(ls.st_mode)
    real = os.path.realpath(full)
    if kind_dir == "ancestor":
        # Only the next step towards an allowed location is shown.
        if rel not in ANCESTORS and not any(rel == r for r in CONFIG_ROOTS + LOG_ROOTS + FILES):
            return None
    if link:
        e["link"] = True
        if not root_of(real) and rel not in ANCESTORS:
            e.update(type="link", readable=False, why="points outside the allowed Splunk locations")
            return e
        try:
            ls = os.stat(full)
        except OSError:
            e.update(type="link", readable=False, why="broken link")
            return e
        e["size"] = ls.st_size
    if stat.S_ISDIR(ls.st_mode):
        e["type"] = "dir"
        why = protected(rel, name, True) or (protected_real(real, True) if link else None)
        if why:
            e.update(readable=False, why=why)
        return e
    if not stat.S_ISREG(ls.st_mode):
        e.update(type="other", readable=False, why="not a regular file")
        return e
    e["type"] = "file"
    kind = "file" if kind_dir == "ancestor" else kind_dir
    why = (protected(rel, name, False) or (protected_real(real, False) if link else None)
           or (None if readable_type(rel, name, kind) else "file type not shown"))
    if why:
        e.update(readable=False, why=why)
    else:
        e["readable"] = os.access(full, os.R_OK)
        if not e["readable"]:
            e["why"] = "the Splunk user can't read it"
    return e


# ---- Secret hiding -------------------------------------------------------------------------------------------------

KV = re.compile(r"^(\s*)([^=\s#\[][^=]*?)(\s*=\s*)(.*)$")


def is_secret_key(key):
    k = key.strip().lower()
    if k in NOT_SECRET_KEY:
        return False
    return bool(SECRET_KEY.search(k.replace("-", "_").replace(".", "_")))


def mask_text(text):
    """Hides secret values line by line. Returns (text, hidden_count)."""
    lines = text.split("\n")
    hidden = 0
    cont = False
    in_pem = False
    for i, line in enumerate(lines):
        if in_pem:
            if PEM_END.search(line):
                in_pem = False
            lines[i] = "********"
            hidden += 1
            continue
        if PEM_BEGIN.search(line):
            in_pem = not PEM_END.search(line)
            lines[i] = "******** (private key hidden by OpsX)"
            hidden += 1
            continue
        if cont:
            cont = line.rstrip().endswith("\\")
            lines[i] = "********"
            continue
        m = KV.match(line)
        if m and not line.lstrip().startswith("#") and is_secret_key(m.group(2)):
            if m.group(4).strip():
                lines[i] = m.group(1) + m.group(2) + m.group(3) + "********"
                hidden += 1
                cont = line.rstrip().endswith("\\")
            continue
        if ENCRYPTED.search(line):
            lines[i] = ENCRYPTED.sub("********", line)
            hidden += 1
    return "\n".join(lines), hidden


def mask_value(key, value):
    if (is_secret_key(key) and value.strip()) or PEM_BEGIN.search(value):
        return "********", True
    if ENCRYPTED.search(value):
        return ENCRYPTED.sub("********", value), True
    return value, False


# ---- Verbs ---------------------------------------------------------------------------------------------------------

def v_info(_a):
    version = None
    try:
        with open(os.path.join(HOME, "etc/splunk.version"), "r", errors="replace") as f:
            for line in f:
                if line.startswith("VERSION="):
                    version = line.split("=", 1)[1].strip()[:40]
    except OSError:
        pass
    out({
        "opsx_splunkconf": 1, "home": HOME, "version": version, "host": socket.gethostname()[:120],
        "user": owner(os.getuid()), "python": sys.version.split()[0],
        "roots": [{"path": r, "kind": k} for r, _rp, k in ROOTS] + [{"path": f, "kind": "file"} for f in FILES if os.path.isfile(os.path.join(HOME, f))],
        "btool": os.access(os.path.join(HOME, "bin/splunk"), os.X_OK), "now": int(time.time()),
    })


def v_list(a):
    rel, real, kind = locate(a.get("path", ""))
    if rel and (protected(rel, os.path.basename(rel), True) or (kind != "ancestor" and protected_real(real, True))):
        raise Refused("protected folder")
    if not os.path.isdir(real):
        raise Refused("not a folder")
    names = []
    try:
        with os.scandir(os.path.join(HOME, rel) if rel else HOME) as it:
            for d in it:
                names.append(d.name)
    except OSError as e:
        out({"error": "can't list: " + (e.strerror or "error"), "code": "failed"}, 4)
    names.sort(key=lambda n: n.lower())
    entries = []
    skipped = 0
    for n in names:
        if not NAME_OK.match(n):
            skipped += 1
            continue
        e = entry(rel, n, kind)
        if e is not None:
            entries.append(e)
        if len(entries) >= MAX_ENTRIES:
            break
    entries.sort(key=lambda e: (0 if e.get("type") == "dir" else 1, e["name"].lower()))
    res = {"path": rel, "kind": kind, "entries": entries, "more": len(entries) >= MAX_ENTRIES, "skipped": skipped}
    while enc_len(res) > BUDGET and len(res["entries"]) > 50:
        res["entries"] = res["entries"][: len(res["entries"]) * 3 // 4]
        res["more"] = True
    out(res)


def file_target(a):
    rel, real, kind = locate(a.get("path", ""))
    if kind == "ancestor":
        raise Refused("not a file")
    name = os.path.basename(rel)
    why = protected(rel, name, False) or protected_real(real, False) or (None if readable_type(rel, name, kind) else "file type not shown")
    if why:
        raise Refused(why)
    try:
        st = os.stat(real)
    except OSError:
        raise Refused("no such file")
    if not stat.S_ISREG(st.st_mode):
        raise Refused("not a regular file")
    return rel, real, kind, st


def sha_of(real, size):
    """SHA-256 of the whole raw file (what an edit is approved against); None above 5 MB."""
    if size > 5 * 1024 * 1024:
        return None
    import hashlib
    h = hashlib.sha256()
    try:
        with open(real, "rb") as f:
            for block in iter(lambda: f.read(65536), b""):
                h.update(block)
    except OSError:
        return None
    return h.hexdigest()


def meta(rel, st, kind, real=None):
    m = {"path": rel, "kind": kind, "size": st.st_size, "mtime": int(st.st_mtime), "mode": oct(stat.S_IMODE(st.st_mode))[2:],
         "owner": owner(st.st_uid)}
    if real is not None and kind != "logs":
        m["sha256"] = sha_of(real, st.st_size)
    return m


def v_stat(a):
    paths = a.get("paths")
    if paths is None:
        try:
            rel, real, kind, st = file_target(a)
        except Refused as e:
            if str(e) == "no such file" and editable(clean(a.get("path", ""))):
                out({"path": clean(a.get("path", "")), "absent": True})
            raise
        out(meta(rel, st, kind, real))
    if not isinstance(paths, list) or len(paths) > 60:
        raise Refused("paths takes up to 60 files")
    files = []
    for p in paths:
        try:
            rel, _real, kind, st = file_target({"path": p})
            files.append(meta(rel, st, kind))
        except Refused as e:
            files.append({"path": str(p)[:300], "error": str(e)})
    out({"files": files, "now": int(time.time())})


def v_read(a):
    rel, real, kind, st = file_target(a)
    size = st.st_size
    want = min(max(int(a.get("max") or 262144), 4096), 1048576)
    from_end = a.get("from") == "end"
    offset = max(0, int(a.get("offset") or 0))
    try:
        fd = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as e:
        out({"error": "can't open: " + (e.strerror or "error"), "code": "failed"}, 4)
    with os.fdopen(fd, "rb") as f:
        head = f.read(8192)
        if b"\x00" in head:
            res = meta(rel, st, kind)
            res.update(binary=True, text="", offset=0, end=0)
            out(res)
        digest = sha_of(real, size) if kind != "logs" else None
        while True:
            start = max(0, size - want) if from_end else min(offset, size)
            f.seek(start)
            chunk = f.read(want)
            end = start + len(chunk)
            if start > 0 and (from_end or offset > 0):
                nl = chunk.find(b"\n")
                if nl >= 0 and from_end:
                    chunk = chunk[nl + 1:]
                    start += nl + 1
            if end < size:
                nl = chunk.rfind(b"\n")
                if nl > 0:
                    end -= len(chunk) - (nl + 1)
                    chunk = chunk[: nl + 1]
            text, hidden = mask_text(chunk.decode("utf-8", errors="replace"))
            res = meta(rel, st, kind)
            res.update(text=text, offset=start, end=end, hidden=hidden, truncated=start > 0 or end < size)
            if digest:
                res["sha256"] = digest
            if enc_len(res) <= BUDGET or want <= 4096:
                out(res)
            # Too big for the channel: size the next window from how well this one compressed (halving wastes room).
            nxt = int(want * BUDGET * 0.92 / enc_len(res))
            want = max(4096, nxt if nxt < want else want // 2)


def v_find(a):
    q = str(a.get("q") or "").strip().lower()
    if len(q) < 2 or len(q) > 100:
        raise Refused("search needs 2-100 characters")
    deadline = time.time() + 20
    hits, visited, partial = [], 0, False
    for r, _rp, kind in ROOTS:
        stack = [r]
        while stack:
            d = stack.pop()
            try:
                it = list(os.scandir(os.path.join(HOME, d)))
            except OSError:
                continue
            for e in sorted(it, key=lambda x: x.name.lower()):
                visited += 1
                if visited > MAX_VISIT or time.time() > deadline:
                    partial = True
                    stack = []
                    break
                if not NAME_OK.match(e.name):
                    continue
                rel = d + "/" + e.name
                is_dir = e.is_dir(follow_symlinks=False)
                if protected(rel, e.name, is_dir):
                    continue
                if is_dir:
                    stack.append(rel)
                if q in rel.lower():
                    if e.is_symlink():
                        real = os.path.realpath(os.path.join(HOME, rel))
                        if not root_of(real) or protected_real(real, is_dir):
                            continue
                    hits.append({"path": rel, "type": "dir" if is_dir else "file",
                                 "readable": is_dir or readable_type(rel, e.name, kind)})
                    if len(hits) >= MAX_HITS:
                        partial = True
                        stack = []
                        break
        if partial:
            break
    out({"q": q, "hits": hits, "partial": partial, "visited": visited})


BT_LINE = re.compile(r"^(/\S+)\s+(.*)$")
# btool prints paths with SPLUNK_HOME as Splunk knows it, which may be a link to the real folder.
HOME_PREFIXES = sorted({p.rstrip("/") for p in (HOME, os.environ.get("OPSX_SPLUNK_HOME") or "", os.environ.get("SPLUNK_HOME") or "") if p},
                       key=len, reverse=True)


def bt_rel(path):
    for p in HOME_PREFIXES:
        if path.startswith(p + "/"):
            return path[len(p) + 1:]
    return None


def v_btool(a):
    conf = str(a.get("conf") or "")
    if not CONF_OK.match(conf):
        raise Refused("bad conf name")
    argv = [os.path.join(HOME, "bin/splunk"), "btool", conf, "list"]
    stanza = a.get("stanza")
    if stanza:
        if not isinstance(stanza, str) or not STANZA_OK.match(stanza) or stanza.startswith("-"):
            raise Refused("bad stanza")
        argv.append(stanza)
    argv.append("--debug")
    app = a.get("app")
    if app:
        if not isinstance(app, str) or not APP_OK.match(app):
            raise Refused("bad app")
        argv.append("--app=" + app)
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, cwd=HOME)
    except subprocess.TimeoutExpired:
        out({"error": "btool took longer than 60 s", "code": "failed"}, 4)
    except OSError as e:
        out({"error": "can't run btool: " + (e.strerror or "error"), "code": "failed"}, 4)
    files, index, stanzas, cur, last = [], {}, [], None, None
    hidden = 0
    for raw in p.stdout.decode("utf-8", errors="replace").split("\n"):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        m = BT_LINE.match(line)
        path = bt_rel(m.group(1)) if m else None
        if path is None:
            if last is not None:  # continuation of a multi-line value
                v, h = mask_value(last[0], last[1] + "\n" + line)
                last[1] = v
                hidden += 1 if h and not last[3] else 0
                last[3] = last[3] or h
            continue
        rest = m.group(2)
        if path not in index:
            index[path] = len(files)
            files.append(path)
        fi = index[path]
        if rest.startswith("[") and rest.rstrip().endswith("]"):
            cur = {"name": rest.strip()[1:-1], "file": fi, "settings": []}
            stanzas.append(cur)
            last = None
            continue
        if cur is None:
            continue
        kv = rest.split("=", 1)
        key = kv[0].strip()
        value = kv[1].strip() if len(kv) > 1 else ""
        value, h = mask_value(key, value)
        hidden += 1 if h else 0
        last = [key, value, fi, h]
        cur["settings"].append(last)
    for s in stanzas:
        s["settings"] = [[k, v, f] for k, v, f, _h in s["settings"]]
    res = {"conf": conf, "stanza": stanza or None, "app": app or None, "files": files, "stanzas": stanzas, "hidden": hidden,
           "exit": p.returncode, "stderr": p.stderr.decode("utf-8", errors="replace")[-600:], "partial": None}
    if enc_len(res) > BUDGET:
        res["stanzas"] = [{"name": s["name"], "file": s["file"], "count": len(s["settings"])} for s in stanzas]
        res["partial"] = "names"
        while enc_len(res) > BUDGET and len(res["stanzas"]) > 20:
            res["stanzas"] = res["stanzas"][: len(res["stanzas"]) * 3 // 4]
            res["partial"] = "some-names"
    out(res)


def v_check(a):
    """`splunk btool check` lines that name one configuration file (values removed: they may be secrets)."""
    rel = clean(a.get("path", ""))
    if not editable(rel):
        raise Refused("check takes an editable .conf path")
    try:
        p = subprocess.run([os.path.join(HOME, "bin/splunk"), "btool", "check", "--debug"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=90, cwd=HOME)
    except subprocess.TimeoutExpired:
        out({"error": "btool check took longer than 90 s", "code": "failed"}, 4)
    except OSError as e:
        out({"error": "can't run btool: " + (e.strerror or "error"), "code": "failed"}, 4)
    names = [pre + "/" + rel for pre in HOME_PREFIXES]
    lines = []
    for line in p.stdout.decode("utf-8", errors="replace").split("\n"):
        if any(n in line for n in names) and not line.strip().startswith("Checking:"):
            line = re.sub(r"\(value:.*?\)\.?\s*$", "", line).strip()
            for pre in HOME_PREFIXES:
                line = line.replace(pre + "/", "")
            lines.append(line[:400])
        if len(lines) >= 100:
            break
    out({"path": rel, "lines": lines, "exit": p.returncode})


# ---- Writing (only through the apply entry point, which sets OPSX_CONF_WRITE=1) -------------------------------------

EDITABLE = re.compile(r"^etc/system/local/[A-Za-z0-9._-]{1,100}\.conf$|^etc/apps/[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}/local/[A-Za-z0-9._-]{1,100}\.conf$")
OP_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MAX_CONTENT = 512 * 1024


def editable(rel):
    return bool(EDITABLE.match(rel or "")) and os.path.basename(rel).lower() not in NO_READ_NAMES


def opsx_dir(*parts):
    return os.path.join(HOME, "var", "opsx", *parts)


def write_allowed():
    if os.environ.get("OPSX_CONF_WRITE") != "1":
        raise Refused("writing is only possible through the apply channel")


def op_id(a):
    v = str(a.get("op") or "")
    if not OP_ID.match(v):
        raise Refused("bad operation id")
    return v


def target_for_write(a):
    """The file to write: editable, inside its allowed location, not a link; its parent must be (or become) a local folder."""
    rel = clean(a.get("path", ""))
    if not editable(rel):
        raise Refused("only etc/system/local/*.conf and etc/apps/<app>/local/*.conf can be changed")
    full = os.path.join(HOME, rel)
    parent = os.path.dirname(full)
    app_dir = os.path.dirname(parent)
    if not os.path.isdir(app_dir) or os.path.islink(app_dir) and not root_of(os.path.realpath(app_dir)):
        raise Refused("the app folder doesn't exist")
    if os.path.lexists(parent) and (os.path.islink(parent) or not os.path.isdir(parent)):
        raise Refused("the local folder is a link or not a folder")
    if os.path.lexists(full) and (os.path.islink(full) or not os.path.isfile(full)):
        raise Refused("the file is a link or not a regular file")
    real_parent = os.path.realpath(parent if os.path.isdir(parent) else app_dir)
    if not root_of(real_parent) or protected_real(os.path.realpath(full), False):
        raise Refused("outside the allowed Splunk locations")
    return rel, full


def current_sha(full):
    return sha_of(full, os.path.getsize(full)) if os.path.isfile(full) else "absent"


def atomic_write(full, data, mode):
    d = os.path.dirname(full)
    tmp = os.path.join(d, ".%s.opsx-%d.tmp" % (os.path.basename(full), os.getpid()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, full)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(d, os.O_RDONLY)
        os.fsync(dfd)
        os.close(dfd)
    except OSError:
        pass


def clean_old(folder, days):
    try:
        for n in os.listdir(folder):
            p = os.path.join(folder, n)
            if os.path.isdir(p) and time.time() - os.path.getmtime(p) > days * 86400:
                import shutil
                shutil.rmtree(p, ignore_errors=True)
    except OSError:
        pass


def v_stage(a):
    write_allowed()
    op = op_id(a)
    i, n = int(a.get("i", -1)), int(a.get("n", 0))
    data = str(a.get("data") or "")
    if not (1 <= n <= 64 and 0 <= i < n) or not re.match(r"^[A-Za-z0-9+/=]{1,3000}$", data):
        raise Refused("bad chunk")
    stage = opsx_dir("stage")
    os.makedirs(stage, mode=0o700, exist_ok=True)
    clean_old(stage, 1)
    d = os.path.join(stage, op)
    os.makedirs(d, mode=0o700, exist_ok=True)
    with open(os.path.join(d, "%02d" % i), "w") as f:
        f.write(data)
    out({"op": op, "i": i, "n": n, "staged": sorted(os.listdir(d))})


def v_apply(a):
    write_allowed()
    import hashlib
    import shutil
    op = op_id(a)
    rel, full = target_for_write(a)
    n = int(a.get("n", 0))
    want, expect = str(a.get("sha") or ""), str(a.get("expect") or "")
    d = opsx_dir("stage", op)
    try:
        parts = [open(os.path.join(d, "%02d" % i)).read() for i in range(n)]
    except OSError:
        raise Refused("not every chunk was staged")
    try:
        z = zlib.decompressobj()
        data = z.decompress(base64.b64decode("".join(parts)), MAX_CONTENT + 1)
        if z.unconsumed_tail or not z.eof:
            raise Refused("the content is larger than 512 KB or incomplete")
    except Refused:
        raise
    except Exception:
        raise Refused("the staged content is damaged")
    if len(data) > MAX_CONTENT or hashlib.sha256(data).hexdigest() != want:
        raise Refused("the staged content doesn't match its SHA-256")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("the content isn't UTF-8 text")
    if "\x00" in text or "********" in text:
        raise Refused("the content holds a hidden secret marker or binary data")
    before = current_sha(full)
    if before != expect:
        raise Refused("the file changed since the request was approved (expected %s, found %s)" % (expect[:12], (before or "?")[:12]))
    backup = opsx_dir("backups", op)
    if os.path.exists(backup):
        raise Refused("this operation was already applied")
    os.makedirs(opsx_dir("backups"), mode=0o700, exist_ok=True)
    os.makedirs(backup, mode=0o700)
    existed = before != "absent"
    mode = stat.S_IMODE(os.stat(full).st_mode) if existed else 0o600
    if existed:
        shutil.copy2(full, os.path.join(backup, "file"))
    parent = os.path.dirname(full)
    made_dir = False
    if not os.path.isdir(parent):
        os.mkdir(parent, 0o755)
        made_dir = True
    with open(os.path.join(backup, "meta.json"), "w") as f:
        json.dump({"path": rel, "existed": existed, "before": before, "after": want, "mode": mode, "made_dir": made_dir, "at": int(time.time())}, f)
    atomic_write(full, data, mode)
    after = current_sha(full)
    shutil.rmtree(d, ignore_errors=True)
    clean_old(opsx_dir("backups"), 90)
    st = os.stat(full)
    out({"path": rel, "before": before, "after": after, "existed": existed, "backup": op, "made_dir": made_dir,
         "mtime": int(st.st_mtime), "mode": oct(stat.S_IMODE(st.st_mode))[2:], "ok": after == want})


def v_restore(a):
    write_allowed()
    op = op_id(a)
    rel, full = target_for_write(a)
    expect = str(a.get("expect") or "")
    backup = opsx_dir("backups", op)
    try:
        with open(os.path.join(backup, "meta.json")) as f:
            m = json.load(f)
    except (OSError, ValueError):
        raise Refused("no backup for that operation on this server")
    if m.get("path") != rel:
        raise Refused("that backup is for another file")
    now = current_sha(full)
    if now != expect or now != m.get("after"):
        raise Refused("the file changed after OpsX wrote it; nothing was restored")
    if m.get("existed"):
        with open(os.path.join(backup, "file"), "rb") as f:
            data = f.read()
        atomic_write(full, data, int(m.get("mode") or 0o600))
    else:
        os.unlink(full)
    result = current_sha(full)
    out({"path": rel, "restored": result, "expected": m.get("before"), "ok": result == m.get("before")})


VERBS = {"info": v_info, "list": v_list, "read": v_read, "find": v_find, "stat": v_stat, "btool": v_btool, "check": v_check,
         "stage": v_stage, "apply": v_apply, "restore": v_restore}


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in VERBS:
        out({"error": "unknown request", "code": "refused"}, 2)
    arg = sys.argv[2]
    if len(arg) > 4400 or not re.match(r"^[A-Za-z0-9_-]*$", arg):
        out({"error": "bad argument", "code": "refused"}, 2)
    try:
        a = json.loads(base64.urlsafe_b64decode(arg + "=" * (-len(arg) % 4)).decode("utf-8")) if arg else {}
        if not isinstance(a, dict):
            raise ValueError("not an object")
    except Exception:
        out({"error": "bad argument", "code": "refused"}, 2)
    try:
        VERBS[sys.argv[1]](a)
    except Refused as e:
        out({"error": str(e), "code": "refused"}, 2)
    except (ValueError, TypeError):
        out({"error": "bad argument", "code": "refused"}, 2)


if __name__ == "__main__" or __name__ == "<stdin>":
    main()
