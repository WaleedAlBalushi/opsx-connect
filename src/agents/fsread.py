# OpsX server file reader helper (ADR-0015). Read-only. Started by /usr/local/bin/opsx-fsread as the unprivileged
# user opsx-fsread (never root), with the system Python in isolated mode:  python3 -I fsread.py <verb> <base64url-json>
# Verbs: info | list | read | find | stat. Paths are relative to "/" ("" is the root itself).
# What it may read: the scope in OPSX_FS_ROOTS (default /) minus OPSX_FS_DENY (always /proc /sys /dev /run), and then
# only what the operating system lets opsx-fsread read. Credentials, keys, shadow files and shell histories are never
# shown even when readable; secret values in readable files are hidden here, on the server, before anything is printed.
# Output: one line "OPSXFS1 <base64(zlib(json))>". Exit: 0 answered, 2 refused, 4 failed.
import base64
import json
import os
import re
import socket
import stat
import sys
import time
import zlib

MARK = "OPSXFS1 "
BUDGET = int(os.environ.get("OPSX_FS_BUDGET") or "22000")  # characters; SSM keeps 24,000 of stdout
ALWAYS_DENY = ["/proc", "/sys", "/dev", "/run"]
MAX_ENTRIES = 2000
MAX_HITS = 300
MAX_VISIT = 80000


def env_paths(name, default):
    v = os.environ.get(name)
    items = [p for p in (v.split(":") if v else default) if p.startswith("/")]
    return [os.path.normpath(p) for p in items]


ROOTS = [os.path.realpath(p) for p in env_paths("OPSX_FS_ROOTS", ["/"])] or ["/"]
DENY = sorted({os.path.realpath(p) for p in env_paths("OPSX_FS_DENY", []) + ALWAYS_DENY})
SHOW_HIDDEN = (os.environ.get("OPSX_FS_HIDDEN") or "yes") != "no"

# Never shown, even when the OS would allow it (metadata only, marked "protected").
PROTECTED_FILES = {"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/security/opasswd", "/etc/sudoers"}
PROTECTED_DIRS = {"/etc/sudoers.d", "/etc/ssl/private", "/etc/pki/tls/private", "/var/lib/sss/secrets", "/root/.gnupg", "/etc/opsx/secrets"}
PROTECTED_DIR_NAMES = {".gnupg", ".password-store", "keyrings", ".vault-token"}
PROTECTED_NAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk", ".netrc", ".pgpass", ".git-credentials",
    ".my.cnf", "credentials", ".bash_history", ".zsh_history", ".mysql_history", ".psql_history", ".python_history",
    ".sh_history", ".lesshst", ".viminfo", "splunk.secret", "passwords.conf", ".vault-token", ".dockercfg", "master.key",
    "secrets.yml", "secrets.yaml", "keytab", "krb5.keytab",
}
PROTECTED_EXT = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ppk", ".gpg", ".asc", ".keytab", ".der", ".crt.key")
PROTECTED_PATTERNS = [re.compile(r"^ssh_host_.*_key$"), re.compile(r".*\.(key|pem)\.(bak|old|orig)$")]
PROTECTED_PATH_PARTS = [("/.aws/", "credentials"), ("/.docker/", "config.json"), ("/.kube/", "config"), ("/.azure/", "accessTokens.json"),
                        ("/.config/gcloud/", "credentials.db")]

SECRET_KEY = re.compile(
    r"(pass(word|wd|4symmkey|phrase|key)?$|password|passwd|pass4symmkey|secret|token|credential|private_?key|api_?key|"
    r"access_?key|auth_?key|sslpassword|client_?secret|bind_?dn_?password|connection_?string|dsn)", re.I)
NOT_SECRET_KEY = {"tokenizer", "passauth", "token_auth_enabled", "tokenauth", "password_hash_algorithm", "passwordauthentication",
                  "permitemptypasswords", "challengeresponseauthentication", "kbdinteractiveauthentication", "pubkeyauthentication"}
KV_LINE = re.compile(r"^(\s*(?:export\s+)?)([A-Za-z_][\w.\-]*)(\s*[:=]\s*)(.+)$")
# A JSON "key": value pair; a value never starts an object or array (so nested secrets are reached too).
JSON_KV = re.compile(r'("([\w.\-]+)"\s*:\s*)("(?:[^"\\]|\\.)*"|[^,}\]\s{\[]+)')
URL_CRED = re.compile(r"([a-z][a-z0-9+.\-]*://[^/\s:@]+:)([^@\s/]+)(@)", re.I)
ENCRYPTED = re.compile(r"\$[0-9]\$[A-Za-z0-9+/=]{6,}")
PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----|-----BEGIN OPENSSH PRIVATE KEY-----")
PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----|-----END PGP PRIVATE KEY BLOCK-----|-----END OPENSSH PRIVATE KEY-----")
MAGIC = [
    (b"\x7fELF", "ELF executable or library"), (b"\x1f\x8b", "gzip archive"), (b"PK\x03\x04", "zip archive (or jar/docx)"),
    (b"\x89PNG", "PNG image"), (b"\xff\xd8\xff", "JPEG image"), (b"GIF8", "GIF image"), (b"%PDF", "PDF document"),
    (b"BZh", "bzip2 archive"), (b"\xfd7zXZ\x00", "xz archive"), (b"SQLite format 3\x00", "SQLite database"),
    (b"\xca\xfe\xba\xbe", "Java class file"), (b"\x28\xb5\x2f\xfd", "zstd archive"), (b"7z\xbc\xaf\x27\x1c", "7-zip archive"),
]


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


# ---- Scope ---------------------------------------------------------------------------------------------------------

def under(p, base):
    return base == "/" or p == base or p.startswith(base + "/")


def in_scope(real):
    return any(under(real, r) for r in ROOTS) and not any(under(real, d) for d in DENY)


def is_ancestor(real):
    """A folder above an allowed root (shown only as the way to it)."""
    return any(r != real and under(r, real) for r in ROOTS)


def clean(rel):
    if not isinstance(rel, str) or len(rel) > 4096 or "\x00" in rel:
        raise Refused("bad path")
    rel = rel.strip().strip("/")
    if rel == "":
        return ""
    parts = rel.split("/")
    for p in parts:
        if p in ("", ".", "..") or any(ord(ch) < 32 for ch in p):
            raise Refused("bad path segment")
    return "/".join(parts)


def abs_of(rel):
    return "/" + rel if rel else "/"


def protected(path, is_dir):
    """Why this path's contents are never shown (None = fine). `path` is absolute (logical or real)."""
    name = os.path.basename(path)
    low = name.lower()
    if is_dir:
        if path in PROTECTED_DIRS or low in PROTECTED_DIR_NAMES:
            return "protected folder (keys or secrets)"
        return None
    parent = os.path.dirname(path)
    if path in PROTECTED_FILES or parent in PROTECTED_DIRS or os.path.basename(parent).lower() in PROTECTED_DIR_NAMES:
        return "protected (credentials or system secrets)"
    if low in PROTECTED_NAMES or low.endswith(PROTECTED_EXT) or any(p.match(low) for p in PROTECTED_PATTERNS):
        return "protected (key, credential or history file)"
    for part, fname in PROTECTED_PATH_PARTS:
        if part in path + "/" and name == fname:
            return "protected (cloud or tool credentials)"
    return None


def locate(rel):
    """(rel, absolute logical path, real path, 'ancestor'|'scope'). Refuses anything outside the scope."""
    rel = clean(rel)
    path = abs_of(rel)
    real = os.path.realpath(path)
    if in_scope(real) and in_scope(path):
        return rel, path, real, "scope"
    if is_ancestor(path) and real == path:
        return rel, path, real, "ancestor"
    if any(under(real, d) or under(path, d) for d in DENY):
        raise Refused("outside the reader's scope (%s is excluded)" % next(d for d in DENY if under(real, d) or under(path, d)))
    raise Refused("outside the reader's scope")


def owner(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:
        return str(uid)


def group(gid):
    try:
        import grp
        return grp.getgrgid(gid).gr_name
    except Exception:
        return str(gid)


def kind_of(mode):
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISLNK(mode):
        return "link"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        return "device"
    return "other"


def meta_of(path, ls, st):
    m = {"size": st.st_size, "mtime": int(st.st_mtime), "mode": oct(stat.S_IMODE(st.st_mode))[2:], "owner": owner(st.st_uid), "group": group(st.st_gid)}
    if stat.S_IMODE(st.st_mode) & (stat.S_ISUID | stat.S_ISGID):
        m["special"] = "setuid/setgid"
    return m


def entry(rel_dir, name, ancestor_listing):
    path = abs_of((rel_dir + "/" + name) if rel_dir else name)
    rel = path[1:]
    try:
        ls = os.lstat(path)
    except OSError as e:
        return {"name": name, "path": rel, "type": "missing", "readable": False, "why": e.strerror}
    e = {"name": name, "path": rel, "type": kind_of(ls.st_mode)}
    if ancestor_listing and not (is_ancestor(path) or in_scope(path)):
        return None
    if stat.S_ISLNK(ls.st_mode):
        e["link"] = True
        try:
            e["target"] = os.readlink(path)[:300]
        except OSError:
            pass
        real = os.path.realpath(path)
        try:
            st = os.stat(path)
        except OSError:
            e.update(readable=False, why="broken link", mtime=int(ls.st_mtime))
            return e
        if not in_scope(real):
            e.update(readable=False, why="points outside the reader's scope")
            return e
        e["type"] = kind_of(st.st_mode)
    else:
        st = ls
        real = path
    e.update(meta_of(path, ls, st))
    t = e["type"]
    if t == "dir":
        why = protected(path, True) or protected(real, True)
        if not why and not in_scope(path) and not is_ancestor(path):
            why = "outside the reader's scope"
        if why:
            e.update(readable=False, why=why)
        elif not os.access(path, os.R_OK | os.X_OK):
            e.update(readable=False, why="permission denied")
        else:
            e["readable"] = True
        return e
    if t != "file":
        e.update(readable=False, why="special file (%s): never opened" % t)
        return e
    why = protected(path, False) or protected(real, False)
    if why:
        e.update(readable=False, why=why)
    elif not os.access(path, os.R_OK):
        e.update(readable=False, why="permission denied")
    else:
        e["readable"] = True
    return e


# ---- Secret hiding -------------------------------------------------------------------------------------------------

def secret_key(k):
    k = k.strip().lower().replace("-", "_").replace(".", "_")
    return k not in NOT_SECRET_KEY and bool(SECRET_KEY.search(k))


def mask_text(text):
    lines = text.split("\n")
    hidden = 0
    in_pem = False
    for i, line in enumerate(lines):
        if in_pem:
            if PEM_END.search(line):
                in_pem = False
            lines[i] = "********"
            continue
        if PEM_BEGIN.search(line):
            in_pem = not PEM_END.search(line)
            lines[i] = "******** (private key hidden by OpsX)"
            hidden += 1
            continue
        stripped = line.lstrip()
        if stripped.startswith(("#", ";", "//")):
            continue
        new = line
        m = KV_LINE.match(line)
        if m and secret_key(m.group(2)) and m.group(4).strip() not in ("", '""', "''"):
            new = m.group(1) + m.group(2) + m.group(3) + "********"
        else:
            new = JSON_KV.sub(lambda j: j.group(1) + ('"********"' if j.group(3).startswith('"') else "********") if secret_key(j.group(2)) else j.group(0), new)
            new = URL_CRED.sub(lambda u: u.group(1) + "********" + u.group(3), new)
            new = ENCRYPTED.sub("********", new)
        if new != line:
            hidden += 1
            lines[i] = new
    return "\n".join(lines), hidden


def magic(head):
    for sig, desc in MAGIC:
        if head.startswith(sig):
            return desc
    return None


# ---- Verbs ---------------------------------------------------------------------------------------------------------

def os_name():
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')[:120]
    except OSError:
        pass
    return None


def v_info(_a):
    import platform
    try:
        groups = [group(g) for g in os.getgroups()]
    except Exception:
        groups = []
    out({"opsx_fsread": 1, "home": "/", "host": socket.gethostname()[:120], "os": os_name(), "kernel": platform.release()[:80],
         "user": owner(os.getuid()), "groups": groups[:40], "root": os.getuid() == 0, "python": sys.version.split()[0],
         "roots": ROOTS, "deny": DENY, "hidden": SHOW_HIDDEN, "now": int(time.time())})


def v_list(a):
    rel, path, real, kind = locate(a.get("path", ""))
    if protected(path, True) or protected(real, True):
        raise Refused("protected folder (keys or secrets)")
    if not os.path.isdir(real):
        raise Refused("not a folder")
    try:
        names = os.listdir(path)
    except PermissionError:
        out({"error": "permission denied: the reader user can't list this folder", "code": "denied"}, 2)
    except OSError as e:
        out({"error": "can't list: " + (e.strerror or "error"), "code": "failed"}, 4)
    entries, skipped, hidden_count = [], 0, 0
    for n in sorted(names, key=lambda x: x.lower()):
        try:
            n.encode("utf-8")
        except UnicodeEncodeError:
            skipped += 1
            continue
        if n.startswith(".") and not SHOW_HIDDEN:
            hidden_count += 1
            continue
        e = entry(rel, n, kind == "ancestor")
        if e is not None:
            entries.append(e)
        if len(entries) >= MAX_ENTRIES:
            break
    entries.sort(key=lambda e: (0 if e.get("type") == "dir" else 1, e["name"].lower()))
    res = {"path": rel, "kind": kind, "entries": entries, "more": len(entries) >= MAX_ENTRIES, "skipped": skipped, "hiddenNotShown": hidden_count}
    while enc_len(res) > BUDGET and len(res["entries"]) > 50:
        res["entries"] = res["entries"][: len(res["entries"]) * 3 // 4]
        res["more"] = True
    out(res)


def file_target(a):
    rel, path, real, kind = locate(a.get("path", ""))
    if kind == "ancestor":
        raise Refused("not a file")
    why = protected(path, False) or protected(real, False)
    if why:
        raise Refused(why)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        raise Refused("no such file")
    except PermissionError:
        out({"error": "permission denied", "code": "denied"}, 2)
    if not stat.S_ISREG(st.st_mode):
        raise Refused("not a regular file (%s): never opened" % kind_of(st.st_mode))
    return rel, path, real, st


def v_stat(a):
    rel, path, real, st = file_target(a)
    m = meta_of(path, st, st)
    m.update(path=rel, readable=os.access(path, os.R_OK))
    out(m)


def v_read(a):
    rel, path, real, st = file_target(a)
    size = st.st_size
    want = min(max(int(a.get("max") or 262144), 4096), 1048576)
    offset = max(0, int(a.get("offset") or 0))
    from_end = a.get("from") == "end"
    try:
        fd = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except PermissionError:
        out({"error": "permission denied: the reader user can't read this file", "code": "denied"}, 2)
    except OSError as e:
        out({"error": "can't open: " + (e.strerror or "error"), "code": "failed"}, 4)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Refused("not a regular file")
        head = f.read(8192)
        base = dict(meta_of(path, st, st), path=rel)
        if b"\x00" in head or magic(head):
            base.update(binary=True, magic=magic(head) or "binary data", text="", offset=0, end=0)
            out(base)
        while True:
            start = max(0, size - want) if from_end else min(offset, size)
            f.seek(start)
            chunk = f.read(want)
            end = start + len(chunk)
            if start > 0 and from_end:
                nl = chunk.find(b"\n")
                if nl >= 0:
                    chunk = chunk[nl + 1:]
                    start += nl + 1
            if end < size:
                nl = chunk.rfind(b"\n")
                if nl > 0:
                    end -= len(chunk) - (nl + 1)
                    chunk = chunk[: nl + 1]
            text, hidden = mask_text(chunk.decode("utf-8", errors="replace"))
            res = dict(base, text=text, offset=start, end=end, hidden=hidden, truncated=start > 0 or end < size)
            if enc_len(res) <= BUDGET or want <= 4096:
                out(res)
            # Too big for the channel: size the next window from how well this one compressed (halving wastes room).
            nxt = int(want * BUDGET * 0.92 / enc_len(res))
            want = max(4096, nxt if nxt < want else want // 2)


def v_find(a):
    q = str(a.get("q") or "").strip().lower()
    if len(q) < 2 or len(q) > 100:
        raise Refused("search needs 2-100 characters")
    rel, path, real, kind = locate(a.get("under", ""))
    if not os.path.isdir(real):
        raise Refused("search starts in a folder")
    deadline = time.time() + 20
    hits, visited, partial, denied = [], 0, False, 0
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            it = list(os.scandir(d))
        except PermissionError:
            denied += 1
            continue
        except OSError:
            continue
        for e in sorted(it, key=lambda x: x.name.lower()):
            visited += 1
            if visited > MAX_VISIT or time.time() > deadline:
                partial = True
                stack = []
                break
            try:
                e.name.encode("utf-8")
            except UnicodeEncodeError:
                continue
            if e.name.startswith(".") and not SHOW_HIDDEN:
                continue
            p = e.path
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if any(under(p, x) for x in DENY) or not (in_scope(p) or is_ancestor(p)):
                continue
            if protected(p, is_dir):
                continue
            if is_dir:
                stack.append(p)
            # By name; a query with "/" matches the whole path (like an editor's file search).
            if q in (p.lower() if "/" in q else e.name.lower()):
                hits.append({"path": p[1:], "type": "dir" if is_dir else ("link" if e.is_symlink() else "file")})
                if len(hits) >= MAX_HITS:
                    partial = True
                    stack = []
                    break
    out({"q": q, "under": rel, "hits": hits, "partial": partial, "visited": visited, "deniedFolders": denied})


VERBS = {"info": v_info, "list": v_list, "read": v_read, "find": v_find, "stat": v_stat}


def drop_to(name):
    """Started as root (through SSM): become the unprivileged reader user for good, before touching any request."""
    import pwd
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        out({"error": "the user %s doesn't exist" % name, "code": "failed"}, 4)
    if pw.pw_uid == 0:
        out({"error": "the reader user must not be root", "code": "refused"}, 2)
    os.initgroups(name, pw.pw_gid)
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    try:
        os.setuid(0)
    except OSError:
        pass
    else:
        out({"error": "could not drop root", "code": "failed"}, 4)
    os.chdir("/")


def main():
    run_as = os.environ.get("OPSX_FS_RUN_AS")
    if os.getuid() == 0 and run_as:
        drop_to(run_as)
    if os.getuid() == 0:
        out({"error": "the reader never runs as root", "code": "refused"}, 2)
    if len(sys.argv) != 3 or sys.argv[1] not in VERBS:
        out({"error": "unknown request", "code": "refused"}, 2)
    arg = sys.argv[2]
    if len(arg) > 6000 or not re.match(r"^[A-Za-z0-9_-]*$", arg):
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


if __name__ == "__main__":
    main()
