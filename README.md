# opsx-connect

The connection script and agents that OpsX installs when you click **Add connection**. Published here so the short command
can download them without OpsX being reachable from the internet.

Nothing in this repository is a secret: no keys, tokens, account ids, addresses or customer data. The command copied from
OpsX carries what belongs to one connection (a one-hour enrollment code and that connection's public keys).

## What runs

| Path | What it is |
|---|---|
| `src/connect.py` | The script. It finds out where it runs (AWS CloudShell or a Linux server), shows every change and asks first |
| `src/agents/` | The read-only agents and their installers, the Splunk tools, the SSM documents and the IAM template |
| `bundles/<version>/opsx-connect.bin` | The same files, packed (xz). The version is the start of the SHA-256 of the files |
| `bundles/<version>/opsx-connect.bin.sig` | RSA-3072 signature (PKCS#1 v1.5, SHA-256) and the public key it was made with |
| `release-key.pem` | That public key |

## How the command checks the download

Before anything from the download runs, the command (Python standard library only):

1. stops if its one-hour code has expired;
2. checks the bundle's SHA-256 against the one OpsX put in the command;
3. checks that the signing key's SHA-256 is the one OpsX put in the command;
4. checks the RSA signature of the bundle with that key.

Any difference stops it with "Nothing was run". OpsX knows the expected values for its own version, so a changed file here
can't run anywhere.

To check a bundle yourself:

```bash
python3 - bundles/<version>/opsx-connect.bin <<'PY'
import hashlib, json, sys
b = open(sys.argv[1], "rb").read(); s = json.load(open(sys.argv[1] + ".sig")); n = bytes.fromhex(s["n"])
want = b"\0\1" + b"\xff" * (len(n) - 54) + bytes.fromhex("003031300d060960864801650304020105000420") + hashlib.sha256(b).digest()
print("signature ok" if pow(int(s["sig"], 16), 65537, int.from_bytes(n, "big")).to_bytes(len(n), "big") == want else "BAD")
print("bundle sha256", hashlib.sha256(b).hexdigest()); print("key sha256", hashlib.sha256(n).hexdigest())
PY
```

## License

Apache License 2.0, see `LICENSE`.
