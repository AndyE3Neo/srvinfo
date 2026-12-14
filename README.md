# srvinfo — VPS audit and documentation toolkit

Scripts that collect what a VPS actually runs and turn it into documentation.
Captures and config backups are encrypted on the host, then uploaded to an
S3 bucket over HTTPS.

## Collect on a host, and send the capture to the bucket

One command. It installs/refreshes the three scripts in `/usr/local/bin`, takes
the audit, encrypts it with the public key already on the host, uploads it, and
removes the plaintext.

```bash
cd /tmp && bash -c '
  set -euo pipefail
  umask 077                            # the capture is root-only while in /tmp
  BASE=https://github.com/AndyE3Neo/srvinfo/raw/refs/heads/main
  BIN=/usr/local/bin
  STAGE=$(mktemp -d)
  trap "rm -rf $STAGE" EXIT

  # Download and verify EVERYTHING before replacing anything: a dropped
  # connection or a login page can return 200 with garbage, and writing
  # straight into /usr/local/bin would leave the host with a truncated script.
  ok=1
  for f in collect.sh capture_routing.sh secure_backup.sh; do
    if ! curl -fsSL "$BASE/$f" -o "$STAGE/$f"; then ok=0; break; fi
    if [ ! -s "$STAGE/$f" ]; then ok=0; break; fi
    if [ "$(head -c 2 "$STAGE/$f")" != "#!" ]; then ok=0; break; fi
    if ! bash -n "$STAGE/$f"; then ok=0; break; fi
  done

  if [ "$ok" -eq 1 ]; then
    for f in collect.sh capture_routing.sh secure_backup.sh; do
      cp "$STAGE/$f" "$BIN/.$f.new"
      chmod 755 "$BIN/.$f.new"
      mv -f "$BIN/.$f.new" "$BIN/$f"      # atomic rename within one directory
    done
    echo "[tools updated in $BIN]"
  else
    echo "[download or verify FAILED: keeping the copies already in $BIN]" >&2
    for f in collect.sh capture_routing.sh secure_backup.sh; do
      [ -x "$BIN/$f" ] || { echo "no $BIN/$f and download failed: stop" >&2; exit 1; }
    done
  fi

  CAP=/tmp/$(hostname).txt
  "$BIN/collect.sh" > "$CAP"
  if "$BIN/secure_backup.sh" --path "$CAP" --name collect --keep 4; then
    rm -f "$CAP"
  else
    echo "[capture NOT uploaded; kept at $CAP (mode 600)]" >&2
    echo "[retry: $BIN/secure_backup.sh --path $CAP --name collect --keep 4]" >&2
    exit 2
  fi
'
```

Why it is written this way:

| Step | Reason |
|---|---|
| `umask 077` | the capture sits in `/tmp`, world-readable by default. Redacted, but still a map of the host. |
| stage in `$STAGE` | working copies are untouched until all three files are downloaded and validated. |
| `head -c 2`, `bash -n` | proves the payload is a script and is not truncated. |
| `cp` -> `chmod` -> `mv` | the rename is atomic, so a running script is never half-written. |
| `/usr/local/bin` | `collect.sh` looks for `capture_routing.sh` there **first**, so the routing section works from any directory. |
| `.$f.new` | hidden name, so `collect.sh` cannot mistake a partial file for a sibling script. |
| `CAP=/tmp/$(hostname).txt` | removed **only after** a successful upload. |
| `--name collect` | retention keeps captures separate from config backups; 4 are kept locally. |

**If the network is down** the command still runs the copies already in
`/usr/local/bin` and warns. It stops only when a file is missing *and* cannot be
downloaded. **If the upload fails** the capture is kept at `/tmp/<host>.txt`
(mode 600) with the exact retry command, and the exit code is 2.

### Required on the host beforehand

- `/etc/vps-backup.pub` — the public key, mode `644`
- `/etc/vps-backup.conf` — bucket, endpoint, region and the two keys, mode `600`,
  owner root
- `curl`, `tar`, `gzip`, `openssl`, `od`

```bash
test -r /etc/vps-backup.pub && echo "public key: OK" || echo "public key: MISSING"
```

Create the settings file once per host, replacing the placeholders with the real
values. The file is `600` before anything is written into it, so the keys are never
readable by another user even for a moment. Key names are read case-insensitively,
so `S3_BUCKET=` and `s3_bucket=` mean the same thing — the host and the operator's
fetcher accept the same file:

```bash
install -m 600 /dev/null /etc/vps-backup.conf
cat > /etc/vps-backup.conf <<'EOF'
s3_bucket=<bucket-id>
s3_endpoint=s3.twcstorage.ru
s3_region=ru-1
s3_access_key=<access-key>
s3_secret_key=<secret-key>
pubkey=/etc/vps-backup.pub
EOF
```

Every field can be overridden for a single run by an environment variable —
`BACKUP_S3_BUCKET`, `BACKUP_S3_ENDPOINT`, `BACKUP_S3_REGION`,
`BACKUP_S3_ACCESS_KEY`, `BACKUP_S3_SECRET_KEY` — which wins over the file. The
whole file can be redirected with `BACKUP_CONF=/path/to/conf`.

**Uploads use `curl` plus `openssl` only.** The request is signed with AWS
Signature Version 4, computed in shell: `openssl dgst -sha256 -mac HMAC` over the
canonical request, `od` to turn the digest into hex. There is no `awscli`
dependency and nothing to install beyond `coreutils`.

### Retention lives in the bucket, not in the script

The uploader never deletes anything remotely. Object lifetime is set server-side by
S3 Object Lock (GOVERNANCE, 7 days) plus lifecycle rules, and the IAM user the
hosts authenticate as deliberately lacks `s3:DeleteObject`. A compromised host
therefore cannot destroy its own backups — which is exactly when they matter.
`--keep N` still prunes the local staging directory so the disk does not fill.

## Fetch and decrypt on the operator machine

Bucket settings live in `~/.vps-backup.conf` on **the operator machine** — never on
a host. The private key stays in `backup-keys/` and never leaves it.

```bash
cat > ~/.vps-backup.conf <<'EOF'
bucket=<bucket-id>
endpoint=s3.twcstorage.ru
region=ru-1
access_key=<access-key>
secret_key=<secret-key>
EOF
chmod 600 ~/.vps-backup.conf

python fetch_backup.py --list
python fetch_backup.py --name collect --list-contents
```

Downloads land in `backup-downloads/<host>/`. Objects are addressed path-style,
`https://<endpoint>/<bucket>/collect/<host>/...`, and the listing walks the
`collect/` prefix with `--host-dir <host>` matching the directory that follows it.
The fetcher is standard library only — no `boto3`, no `pip install` — so it runs on
any machine with Python 3.8+.

### When the listing comes back empty

An empty list has three different causes and the fix differs for each, so the tool
prints which one it found instead of a bare "nothing found":

| What it says | What it means |
| --- | --- |
| the bucket is empty | The keys are right and there is nothing stored yet. Run `secure_backup.sh` on a host. |
| the signature was accepted, service objects exist, no archives | Each host authenticated and left its `collect/<host>/.probe` marker, but no archive was uploaded. Look at that host's `secure_backup.sh` output and its exit code 2. |
| N objects, none matched the filter | The store has data; `--host-dir` or `--name` excluded all of it. Run `--list` without filters. |

The `.probe` marker is written by `secure_backup.sh` itself, just before the archive,
and is the difference between "the credentials are wrong, from here" and "the
credentials work, from the host". It is never listed as an archive, and a failed
marker does not fail the backup.

> **Archive format.** `secure_backup.sh` below 1.5.0 wrote archives with no HMAC;
> those are **refused** by the current decryptor rather than restored unchecked.
> Re-take them with the current script.

## Documentation

The inventory is the source of truth; pages and diagrams are generated from it and
a validator compares what is written against what the hosts report.

```bash
python parse_audit.py --all
python validate.py
python build_docs.py
python serve.py --open        # http://127.0.0.1:8777
python run_all.py --tests     # everything
```
