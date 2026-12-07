# Restoring this OpsX recovery package

This folder is a complete, encrypted copy of a server's environment (format `opsx-recovery/1`). You can restore it on
any compatible Linux server **without OpsX and without the old server**. You need:

- this folder (copied with `rsync`, `aws s3 cp --recursive`, `rclone`, a USB disk…);
- a **recovery key**: an age identity file (`AGE-SECRET-KEY-1…`) made by your engineers. OpsX never had it;
- Linux with `python3` (3.6+), `age`, `tar` and `zstd` (`apt install age zstd` or `dnf install age zstd`).

## 1. Check that nothing is damaged or altered (no key needed)

```
python3 restore/opsx-restore verify . --pubkey restore/opsx-signing-key.pem
```

Compare the key with the **OpsX signing key printed in your recovery kit**: the copy inside the package proves nothing
by itself. Every file's size and SHA-256 is checked; a damaged part is named.

## 2. See what is inside, then plan (a dry run that changes nothing)

```
sudo python3 restore/opsx-restore inspect . -i /path/to/recovery.key
sudo python3 restore/opsx-restore plan    . -i /path/to/recovery.key
```

The plan checks the operating system, architecture, free space and tools, and lists every change. A target folder that
already exists and isn't empty stops that part: nothing is ever overwritten. `--move-aside` renames it to
`<folder>.pre-restore-<time>` first. `--only splunk,postgresql` restores just those parts. `--root /mnt/check` restores
the files under another folder to look at them.

## 3. Restore, check and report

```
sudo python3 restore/opsx-restore apply  . -i /path/to/recovery.key            # asks before each part
sudo python3 restore/opsx-restore check  . -i /path/to/recovery.key            # application checks, repeatable
python3      restore/opsx-restore report . [--json]                             # the recovery report
```

Services are not started unless you add `--start`. A restore that stopped part-way resumes where it stopped: run the same
`apply` again. The report says **recovered** only when every selected part restored and its checks passed; otherwise
**partially recovered** or **failed**, with the reasons. In OpsX you can import the JSON report as restore-test evidence.

## Without opsx-restore (by hand)

Each part is an independent age file. For a part list `parts/<component>/<stream>.0000.age`, `.0001.age`, … (the order
and the stream types are in the manifest):

```
age -d -i recovery.key manifest.age > manifest.json            # what each stream is
for p in parts/files-opt/tar.*.age; do age -d -i recovery.key "$p"; done | zstd -d | sudo tar -x -p --same-owner -C /
```

Database dumps (`pg_dump` streams) aren't compressed again: `age -d … | pg_restore -C -d postgres`.

## What is never in the package

Machine and provider settings (network configuration, `/etc/fstab`, machine-id, cloud agents, SSH host keys) and
secrets that weren't approved for it (for example Splunk's `splunk.secret`, OpsX's master key, private keys). The
manifest lists each one with the reason, and `inspect` shows what a restore will ask for.
