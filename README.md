# srvinfo — VPS audit and documentation toolkit

Scripts that collect what a VPS actually runs and turn it into documentation.

## Collect on a host, and send the capture over FTP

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
| `--name collect` | retention keeps captures separate from config backups; 4 are kept. |

**If the network is down** the command still runs the copies already in
`/usr/local/bin` and warns. It stops only when a file is missing *and* cannot be
downloaded. **If the upload fails** the capture is kept at `/tmp/<host>.txt`
(mode 600) with the exact retry command, and the exit code is 2.

### Required on the host beforehand

- `/etc/vps-backup.pub` — the public key, mode `644`
- `/etc/vps-backup.conf` — FTP host, login and password, mode `600`, owner root
- `curl`, `tar`, `gzip`, `openssl`

```bash
test -r /etc/vps-backup.pub && echo "public key: OK" || echo "public key: MISSING"
```

## Fetch and decrypt on the operator machine

FTP settings live in `~/.vps-backup.conf` on **the operator machine** — never on a
host. The private key stays in `backup-keys/` and never leaves it.

```bash
cat > ~/.vps-backup.conf <<'EOF'
host=<ftp-host>
port=21
user=<login>
pass=<password>
EOF
chmod 600 ~/.vps-backup.conf

python tools/fetch_backup.py --list
python tools/fetch_backup.py --name collect --list-contents
```

Downloads land in `backup-downloads/<host>/`.

> **Archive format.** `secure_backup.sh` below 1.5.0 wrote archives with no HMAC;
> those are **refused** by the current decryptor rather than restored unchecked.
> Re-take them with the current script.

## Documentation

The inventory is the source of truth; pages and diagrams are generated from it and
a validator compares what is written against what the hosts report.

```bash
python tools/parse_audit.py --all
python tools/validate.py
python tools/build_docs.py
python tools/serve.py --open        # http://127.0.0.1:8777
python tools/run_all.py --tests     # everything
```
