#!/usr/bin/env bash
# ==============================================================================
#  collect.sh — VPS documentation collector / сборщик данных для документации
#  Version: 2.6.0
#
#  Derived from AndyE3Neo/srvinfo audit.sh (same information backbone), with:
#    * structured section markers      -> machine-parseable output
#    * secret redaction ON by default  -> safe to commit to the documentation repo
#    * non-interactive sudo (-n)       -> never hangs waiting for a password
#    * per-section failure reporting   -> the docs can state what was NOT collected
#    * container VPN: also collects WireGuard running INSIDE containers,
#      which wg show on the host cannot see
#    * read-only: writes nothing to the audited host
#
#  Usage / Использование:
#     ./collect.sh > $(hostname).txt        # основной способ: файл по имени хоста
#     ./collect.sh --out /tmp/edge.txt      # то же, но путь задаётся явно
#     ./collect.sh --raw > /tmp/edge.raw    # БЕЗ редакции секретов — не коммитить
#     ./collect.sh --label vps-edge-01      # переопределить имя хоста
#
#  Запуск одной строкой с GitHub (скрипт ничего не пишет на диск, вывод — в файл
#  рядом, имя берётся из hostname):
#
#     curl -fsSL <RAW_URL>/collect.sh | bash > "$(hostname).txt"
#
#  где <RAW_URL> — например
#     https://raw.githubusercontent.com/<user>/<repo>/main/tools
#  либо, для приватного репозитория, локальная копия:
#     bash collect.sh > "$(hostname).txt"
#
#  Имя хоста подставляется самим скриптом в поле label, так что --label обычно не
#  нужен: `hostname` в имени файла и `label` в аудите совпадут.
#
#  Exit codes: 0 ok, 1 usage error, 2 output write failure.
# ==============================================================================
set -o pipefail

VERSION="2.6.0"
LABEL=""
OUTFILE=""
REDACT=1
SUDO=""
SUDO_OK=0
FAILED_SECTIONS=()
SKIPPED_SECTIONS=()

# ------------------------------------------------------------------------------ args
while [ $# -gt 0 ]; do
  case "$1" in
    --raw)        REDACT=0 ;;
    --out)        shift; OUTFILE="${1:-}" ;;
    --label)      shift; LABEL="${1:-}" ;;
    -h|--help)
      # `$0` is "bash" when the script arrives on stdin (`curl ... | bash`), so the
      # header cannot be read back from the file in that case. Print an embedded
      # summary instead of silently showing nothing.
      if [ -r "$0" ] && [ "$0" != "bash" ] && [ "$0" != "-bash" ]; then
        sed -n '2,32p' "$0"
      else
        cat <<'USAGE'
collect.sh — VPS documentation collector (redacted by default, read-only)

  ./collect.sh > "$(hostname).txt"     main use: one file named after the host
  ./collect.sh --out FILE              write to FILE instead of stdout
  ./collect.sh --raw                   NO redaction — do not commit the output
  ./collect.sh --label NAME            override the host label

Runs as root or with NOPASSWD sudo for the privileged sections; without it those
sections are reported as skipped instead of failing. Nothing is written to the
audited host. See docs/audit.md in the documentation repository.
USAGE
      fi
      exit 0
      ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

if [ -z "$LABEL" ]; then LABEL="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)"; fi

# ------------------------------------------------------------------------------ helpers
have() { command -v "$1" >/dev/null 2>&1; }

# Non-interactive sudo only. Never prompts, so the audit can run unattended.
if [ "$(id -u)" -eq 0 ]; then
  SUDO=""; SUDO_OK=1
elif have sudo && sudo -n true >/dev/null 2>&1; then
  SUDO="sudo -n"; SUDO_OK=1
else
  SUDO=""; SUDO_OK=0
fi

section() {
  printf '\n@@@SECTION %s@@@\n' "$1"
}

end_section() {
  printf '@@@END %s@@@\n' "$1"
}

# Run a command, mark the section failed if it exits non-zero, print nothing extra.
run() {
  local name="$1"; shift
  section "$name"
  if "$@" 2>&1; then :; else
    printf '!!! command failed (exit %s): %s\n' "$?" "$*"
    FAILED_SECTIONS+=("$name")
  fi
  end_section "$name"
}

# Like run, but the section is skipped entirely when the tool is missing.
run_if() {
  local name="$1" tool="$2"; shift 2
  if ! have "$tool"; then
    section "$name"
    printf '[skipped: %s not installed]\n' "$tool"
    end_section "$name"
    SKIPPED_SECTIONS+=("$name($tool)")
    return 0
  fi
  run "$name" "$@"
}

# NOTE on privileged sections: they do NOT go through a shared helper, because each
# one needs its own fallback when sudo is unavailable (e.g. the firewall section
# probes several tools, `sshd_config` falls back to reading the config file, and
# `recent_access` reports which values it could not obtain). Each such section
# therefore checks $SUDO_OK inline and records itself in SKIPPED_SECTIONS.

# ==============================================================================
#  COLLECTION
# ==============================================================================
collect() {

printf '@@@AUDIT-META@@@\n'
printf 'collector_version=%s\n' "$VERSION"
printf 'label=%s\n' "$LABEL"
printf 'collected_at=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf 'collected_at_local=%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')"
printf 'run_as_uid=%s\n' "$(id -u)"
printf 'sudo_available=%s\n' "$([ "$SUDO_OK" -eq 1 ] && echo yes || echo no)"
printf 'redacted=%s\n' "$([ "$REDACT" -eq 1 ] && echo yes || echo no)"
printf '@@@END AUDIT-META@@@\n'

# ---------------------------------------------------------------- system
run system_info      hostnamectl
run system_uptime    uptime
run system_uname     uname -a
# `systemd-detect-virt` is absent on non-systemd hosts; treat that as "unknown"
# rather than as a failed section. `[ -f ]` also exits non-zero when the file is
# absent, which is the NORMAL case, so both branches must exit 0.
run_if system_virt   systemd-detect-virt systemd-detect-virt
run system_reboot    sh -c 'if [ -f /var/run/reboot-required ]; then cat /var/run/reboot-required; else echo "no reboot required"; fi'

run_if cpu_info      lscpu      lscpu
run_if memory_info   free       free -h
run_if disk_usage    df         df -h -x tmpfs -x devtmpfs -x overlay
run_if disk_layout   lsblk      lsblk -o NAME,SIZE,FSTYPE,TYPE,MOUNTPOINT
run_if swap_info     swapon     swapon --show

# ---------------------------------------------------------------- network
run_if net_addresses ip         ip -brief address
run_if net_addresses4 ip        ip -4 -o address
run_if net_routes    ip         ip route
run_if net_routes6   ip         ip -6 route
run_if net_neigh     ip         ip neigh
run_if net_dns       cat        cat /etc/resolv.conf

# Policy-based routing. `ip route` alone does NOT show this: a host can route by
# fwmark via `ip rule` into a separate table, with membership held in ipset sets
# and the rules applied by the owner's own scripts. Rebuilding such a host without
# those is impossible, and they existed only on a disk with no backup — which is
# why this section exists.
#
# capture_routing.sh does the deep capture. It is called only when present, so
# collect.sh still works as a standalone file fetched from GitHub with no repo
# around it.
# ВАЖНО ПРО run_if: он делает `shift 2`, поэтому КОМАНДА должна начинаться с
# исполняемой программы. `run_if NAME sh -c '...'` съедает `sh` как имя
# проверяемого инструмента, и дальше выполняется `-c '...'` — то есть bash ищет
# команду с именем `-c` и получает 127. Раздел молча падал на всех пяти хостах.
#
# NB about run_if: it does `shift 2`, so the COMMAND must start with the program to
# run. `run_if NAME sh -c '...'` consumes `sh` as the tool name and then executes
# `-c '...'`, so bash looks for a command literally named `-c` and exits 127. The
# section failed silently on all five hosts.
#
# Поэтому третий аргумент — настоящая команда, а инструмент называется отдельно.
run_if net_rules     ip         ip rule show
run_if net_tables    ip         ip route show table all
run_if net_ipsets    ipset      sh -c 'ipset list -n; echo "--- membership counts"; for s in $(ipset list -n); do printf "%s: %s entries\n" "$s" "$(ipset list "$s" 2>/dev/null | grep -cE "^[0-9]")"; done'
run_if net_fwmarks   nft        sh -c 'nft list ruleset 2>/dev/null | grep -iE "mark|fwmark" | head -n 40'
if [ -r /usr/local/bin/capture_routing.sh ]; then
  run routing_capture /usr/local/bin/capture_routing.sh --stdout
elif [ -r /root/capture_routing.sh ]; then
  run routing_capture /root/capture_routing.sh --stdout
elif [ -r ./capture_routing.sh ]; then
  run routing_capture ./capture_routing.sh --stdout
else
  section routing_capture
  echo "[capture_routing.sh not found: routing scripts and ipset contents not captured]"
  # Текст обязан называть ТЕКУЩИЙ КАТАЛОГ, а не «рядом с collect.sh»: проверка
  # выше — `./capture_routing.sh`, то есть путь относительно cwd, а не каталога
  # самого скрипта. Сообщение «beside collect.sh» отправляло читателя класть файл
  # рядом со скриптом в /usr/local/bin, где проверка его не найдёт, если запуск
  # идёт из другого места.
  #
  # The message must name the CURRENT DIRECTORY, not "beside collect.sh": the check
  # above is `./capture_routing.sh`, i.e. relative to cwd, not to the directory of
  # the script itself. "beside collect.sh" sent the reader to put the file next to
  # the script in /usr/local/bin, where this lookup will not find it when run
  # elsewhere. No apostrophes in this comment: one would close the quoted string.
  echo "[searched: /usr/local/bin/, /root/, and the current directory ($PWD)]"
  echo "[put capture_routing.sh in the CURRENT directory, or in /usr/local/bin or /root]"
  end_section routing_capture
fi

# ---------------------------------------------------------------- sockets
run_if listening_ports ss        ss -tulnp
run_if established     ss        sh -c 'ss -tunap 2>/dev/null | grep -i estab | head -n 200'
run_if socket_summary  ss        ss -s

# ---------------------------------------------------------------- firewall
# Every available tool is probed, not just the first one found. A host often has
# ufw installed-but-inactive while nftables (or iptables) actually does the
# filtering — stopping at ufw would wrongly conclude the host is unprotected.
section firewall
  fw_found=0

  if have ufw; then
    fw_found=1
    echo '--- ufw'
    if [ "$SUDO_OK" -eq 1 ]; then $SUDO ufw status verbose 2>&1 || echo '[ufw query failed]'; else echo '[ufw present, no sudo: status unavailable]'; fi
  fi

  if have firewall-cmd; then
    fw_found=1
    echo '--- firewalld'
    firewall-cmd --list-all 2>&1 || echo '[firewalld query failed]'
  fi

  if have nft; then
    fw_found=1
    echo '--- nftables'
    if [ "$SUDO_OK" -eq 1 ]; then $SUDO nft list ruleset 2>&1 | head -n 400; else echo '[nftables present, no sudo]'; fi
  fi

  if have iptables; then
    fw_found=1
    echo '--- iptables'
    if [ "$SUDO_OK" -eq 1 ]; then $SUDO iptables -L -n -v 2>&1 | head -n 400; else echo '[iptables present, no sudo]'; fi
  fi

  if [ "$fw_found" -eq 0 ]; then
    echo '--- none'
    echo '[no recognised firewall tool installed]'
  fi
end_section firewall

# ---------------------------------------------------------------- services
run_if systemd_running systemctl systemctl list-units --type=service --state=running --no-pager
run_if systemd_failed  systemctl systemctl list-units --type=service --state=failed --no-pager
run_if systemd_enabled systemctl systemctl list-unit-files --type=service --state=enabled --no-pager
run_if systemd_timers  systemctl systemctl list-timers --all --no-pager
run_if systemd_sockets systemctl systemctl list-units --type=socket --state=listening --no-pager

# ---------------------------------------------------------------- docker
if have docker; then
  run docker_version  docker version --format '{{.Server.Version}}'
  # `docker info` leaks registry credentials in some configurations, so only the
  # fields the documentation needs are requested.
  run docker_info     docker info --format 'Server Version: {{.ServerVersion}}{{"\n"}}Storage Driver: {{.Driver}}{{"\n"}}Containers: {{.Containers}}{{"\n"}}Running: {{.ContainersRunning}}{{"\n"}}Images: {{.Images}}{{"\n"}}Logging Driver: {{.LoggingDriver}}'
  run docker_ps       docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
  run docker_images   docker images --format 'table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.CreatedSince}}\t{{.Size}}'
  run docker_networks docker network ls
  run docker_volumes  docker volume ls
  run docker_compose  sh -c 'docker compose version 2>/dev/null || docker-compose version 2>/dev/null || echo "no compose"'

  # Inspect summary: restart policy, networks, mounts, healthcheck, ports.
  # Environment variables are NOT printed here — they are the main secret leak.
  section docker_inspect_summary
  for c in $(docker ps -aq 2>/dev/null); do
    docker inspect "$c" --format \
'--- {{.Name}}
image={{.Config.Image}}
restart={{.HostConfig.RestartPolicy.Name}}
networks={{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}
mounts={{range .Mounts}}{{.Source}}:{{.Destination}}:{{if .RW}}rw{{else}}ro{{end}} {{end}}
health={{if .Config.Healthcheck}}yes{{else}}none{{end}}
status={{.State.Status}}
started={{.State.StartedAt}}' 2>&1 || echo "inspect failed for $c"
  done
  end_section docker_inspect_summary

  # Compose files actually present on disk (locations only, contents stay on the host).
  # When no sudo is available the search simply covers less; that is not a failure.
  section docker_compose_files
  if [ "$SUDO_OK" -eq 1 ]; then
    $SUDO find /srv /opt /root /home -maxdepth 4 \( -name 'docker-compose.yml' -o -name 'docker-compose.yaml' -o -name 'compose.yml' \) -type f 2>/dev/null | head -n 100
  else
    find /srv /opt /home -maxdepth 4 \( -name 'docker-compose.yml' -o -name 'docker-compose.yaml' -o -name 'compose.yml' \) -type f 2>/dev/null | head -n 100
    echo '[note: /root not searched without sudo]'
  fi
  end_section docker_compose_files

  # SINGLE-quoted shell string so the format braces reach docker untouched, and `$c`
  # is QUOTED: an unquoted id is split on whitespace and glob-expanded, so a container
  # whose name contains a space or a wildcard character produced a broken command
  # rather than an error.
  run docker_container_env_keys sh -c 'docker ps -q | while read -r c; do echo "--- $c"; docker inspect "$c" --format "{{range .Config.Env}}{{println .}}{{end}}" 2>/dev/null | sed "s/=.*//"; done'

  # COMPOSE SECRET HYGIENE.
  #
  # The section above proves a variable EXISTS; it cannot show whether the value in
  # the compose file is a literal or a reference to .env. A compose file with
  # `POSTGRES_PASSWORD: hunter2` commits that password forever, and it is the first
  # thing anyone restoring the host reads.
  #
  # ONLY THE SHAPE IS COLLECTED, NEVER THE VALUE. For every key that looks secret
  # the collector prints one of three verdicts:
  #   ref=${VAR} / ref=$VAR  the value comes from .env (or the environment) and is
  #                          NOT collected here — this is the correct shape;
  #   verdict=LITERAL        the value is written out in the compose file itself,
  #                          reported by LENGTH only;
  #   verdict=literal-*      a literal that looks like a placeholder.
  # A value is echoed ONLY when it is a variable reference, and then only its NAME:
  # the report proves a secret is hardcoded without copying the secret into the
  # audit.
  #
  # .env ITSELF IS NEVER READ. Only whether the file exists and its key NAMES.
  #
  # WHY NOT `docker compose config`: it resolves every variable and prints the
  # composed result, i.e. all secrets in cleartext. It is exactly the wrong tool.
  section compose_secret_hygiene
  compose_files=$(if [ "$SUDO_OK" -eq 1 ]; then
                    $SUDO find /srv /opt /root /home -maxdepth 4 \
                      \( -name 'docker-compose.yml' -o -name 'docker-compose.yaml' \
                         -o -name 'compose.yml' -o -name 'compose.yaml' \) -type f 2>/dev/null
                  else
                    find /srv /opt /home -maxdepth 4 \
                      \( -name 'docker-compose.yml' -o -name 'docker-compose.yaml' \
                         -o -name 'compose.yml' -o -name 'compose.yaml' \) -type f 2>/dev/null
                  fi | head -n 40)
  if [ -z "$compose_files" ]; then
    echo '[no compose file found]'
  else
    for cf in $compose_files; do
      printf -- '--- file %s\n' "$cf"
      # Does a .env sit beside it? Its ABSENCE is the finding that matters: a
      # ${VAR} reference with no .env resolves to empty at run time.
      #
      # `-e` rather than `-r`: inside a CONTAINER the compose file is usually
      # bind-mounted and owned by root, so a `-r` test run as a non-root user
      # reports "no .env" for a file that exists. The file is not read here, only
      # named, so existence is the right question.
      cf_dir=$(dirname "$cf")
      if [ -e "$cf_dir/.env" ]; then
        printf 'env_file=%s/.env present=yes\n' "$cf_dir"
        # Key NAMES only, never values. The value part is everything after the
        # first `=`, so a value that itself contains `=` cannot leak.
        printf 'env_keys=%s\n' "$(
          $SUDO grep -hoE '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=' \
            "$cf_dir/.env" 2>/dev/null \
          | sed -E 's/^[[:space:]]*(export[[:space:]]+)?//; s/[[:space:]]*=$//' \
          | sort -u | tr '\n' ',' )"
      else
        printf 'env_file=%s/.env present=no\n' "$cf_dir"
      fi
      # Secret-shaped keys, one verdict per line. The sed rewrite turns
      # `KEY: value` / `KEY=value` into `KEY<TAB>value`; the shell case below
      # decides whether that value is a reference or a literal.
      $SUDO grep -hE '^[[:space:]]*-?[[:space:]]*[A-Za-z_][A-Za-z0-9_.-]*[[:space:]]*[:=]' "$cf" 2>/dev/null \
        | grep -iE '(pass(word|wd)?|secret|token|api[_-]?key|apikey|credential|auth|private[_-]?key|access[_-]?key|psk)' \
        | sed -E \
            -e 's/^[[:space:]]*-?[[:space:]]*//' \
            -e 's/[[:space:]]*[:=][[:space:]]*/|/' \
            -e 's/[[:space:]]+$//' \
            -e 's/^([^|]*)\|(.*)$/\1\t\2/' \
        | while IFS="$(printf '\t')" read -r skey sval; do
            [ -n "$skey" ] || continue
            # Strip surrounding quotes so a quoted reference is still recognised.
            sval=$(printf '%s' "$sval" | sed -E "s/^[\"']//; s/[\"']\$//")
            case "$sval" in
              '${'*)
                # A `${...}` reference. ONLY THE VARIABLE NAME IS PRINTED.
                #
                # `${DB_PASS:-hunter2}` is a valid reference whose FALLBACK is a
                # real secret: printing the expression verbatim would copy hunter2
                # into the audit. This was found by simulating the pipeline before
                # running it on a host. The name is extracted up to the first
                # character that ends it (`:`, `}`, `-`, `#`, `%`, `/`), and
                # everything after that is dropped unread.
                refname=$(printf '%s' "$sval" | sed -E 's/^\$\{([A-Za-z_][A-Za-z0-9_]*).*/\1/')
                printf 'secret_key=%s ref=${%s}\n' "$skey" "$refname" ;;
              '$'[A-Za-z_]*)
                # A bare `$VAR`: the whole token is the name, nothing follows it
                # that could hold a value. Safe to print as-is.
                refname=$(printf '%s' "$sval" | sed -E 's/^\$([A-Za-z_][A-Za-z0-9_]*).*/\1/')
                printf 'secret_key=%s ref=$%s\n' "$skey" "$refname" ;;
              '')
                # `KEY:` with the value on following lines (YAML block) or empty.
                printf 'secret_key=%s ref=nested-or-empty\n' "$skey" ;;
              *)
                # A LITERAL. The value is never printed: only that it is literal,
                # how long it is, and whether it looks like a placeholder.
                vlen=$(printf '%s' "$sval" | wc -c | tr -d ' ')
                case "$sval" in
                  *'${'*) verdict="literal-with-interpolation" ;;
                  ChangeMe*|change*me*|CHANGE_ME*|changeme*|'***'*|*'<='*|*'>'*) verdict="literal-placeholder" ;;
                  *) verdict="LITERAL" ;;
                esac
                printf 'secret_key=%s ref=none verdict=%s len=%s\n' "$skey" "$verdict" "$vlen" ;;
            esac
          done
    done
    # Summary counts. The per-file loop above runs in a pipeline, so counters set
    # inside it would die with the subshell; the counts are therefore recomputed
    # here from the same greps. A LITERAL count above zero is the finding that
    # matters: it means a real secret is stored in a file that gets copied around.
    compose_file_count=$(printf '%s\n' "$compose_files" | grep -c .)
    literal_count=$(
      for cf in $compose_files; do
        $SUDO grep -hE '^[[:space:]]*-?[[:space:]]*[A-Za-z_][A-Za-z0-9_.-]*[[:space:]]*[:=]' "$cf" 2>/dev/null \
          | grep -iE '(pass(word|wd)?|secret|token|api[_-]?key|apikey|credential|auth|private[_-]?key|access[_-]?key|psk)' \
          | sed -E -e 's/^[[:space:]]*-?[[:space:]]*//' -e 's/[[:space:]]*[:=][[:space:]]*/|/' \
          | awk -F'|' '{v=$2; gsub(/^[[:space:]]+|[[:space:]]+$/,"",v); gsub(/^["\x27]|["\x27]$/,"",v);
                        if (v != "" && v !~ /^\$/) print "LITERAL"}'
      done | grep -c LITERAL
    )
    printf 'compose_files_scanned=%s\n' "$compose_file_count"
    printf 'compose_secrets_literal=%s\n' "$literal_count"
    if [ "$literal_count" -gt 0 ]; then
      printf 'compose_verdict=INSECURE\n'
    else
      printf 'compose_verdict=OK\n'
    fi
  fi
  end_section compose_secret_hygiene
else
  section docker_ps
  echo '[docker not installed]'
  end_section docker_ps
fi

# ---------------------------------------------------------------- podman
if have podman; then
  run podman_ps     podman ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
  run podman_images podman images
fi

# ---------------------------------------------------------------- cron
section cron_jobs
echo '--- user crontab'
crontab -l 2>/dev/null || echo '[no user crontab]'
echo '--- system crontabs'
if [ "$SUDO_OK" -eq 1 ]; then $SUDO ls -la /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly 2>/dev/null; else ls -la /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly 2>/dev/null; fi
echo '--- cron entries (crontab files, secrets masked)'
if [ "$SUDO_OK" -eq 1 ]; then $SUDO grep -rhvE '^\s*#' /etc/cron.d /var/spool/cron/crontabs 2>/dev/null | grep -v '^\s*$' | head -n 100; fi
end_section cron_jobs

# ---------------------------------------------------------------- packages
section installed_packages
if have apt-mark; then
  apt-mark showmanual 2>/dev/null | sort | head -n 500
elif have dnf; then
  dnf repoquery --userinstalled 2>/dev/null | head -n 500
elif have rpm; then
  rpm -qa --last 2>/dev/null | head -n 200
elif have pacman; then
  pacman -Qe 2>/dev/null | head -n 300
else
  echo '[no supported package manager]'
fi
end_section installed_packages

# ---------------------------------------------------------------- users & ssh
section users
echo '--- login-capable users (no password hashes)'
awk -F: '$7 !~ /(nologin|false)$/ {print $1":"$3":"$6":"$7}' /etc/passwd 2>/dev/null
echo '--- sudo group'
getent group sudo wheel 2>/dev/null
echo '--- authorized_keys counts'
for h in /root /home/*; do
  [ -f "$h/.ssh/authorized_keys" ] && printf '%s: %s keys\n' "$h" "$(grep -cvE '^\s*(#|$)' "$h/.ssh/authorized_keys" 2>/dev/null)"
done
end_section users

section sshd_config
if [ "$SUDO_OK" -eq 1 ]; then $SUDO sshd -T 2>/dev/null | grep -iE '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|kbdinteractiveauthentication|allowusers|allowgroups|x11forwarding|maxauthtries|challengeresponseauthentication)' || echo '[sshd -T unavailable]'; else grep -hiE '^\s*(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|AllowUsers|AllowGroups|MaxAuthTries)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || echo '[no sshd config readable]'; fi
end_section sshd_config

# ---------------------------------------------------------------- vpn
if have wg; then
  # NOTE: `wg show` prints PUBLIC keys only — safe to collect.
  run wireguard_status wg show all
  run wireguard_configs sh -c 'ls -la /etc/wireguard/ 2>/dev/null || echo "[no /etc/wireguard]"'
fi

# AmneziaWG is a separate binary: `wg show` returns NOTHING for an AmneziaWG
# interface, which once made a hub look like it had no peers at all. The
# obfuscation parameters it prints (jc/jmin/jmax/s1-s4/h1-h4, i1-i5, and the
# 2.0 fields header protection key / content padding addition / random trailers /
# disable cookies) are stripped by the redactor below, because the set of them
# is the tunnel fingerprint.
if have awg; then
  run awg_status awg show all
  run awg_configs sh -c 'ls -la /etc/wireguard/ 2>/dev/null || echo "[no /etc/wireguard]"'
fi

# ---------------------------------------------------------------- container VPN
# A WireGuard interface can live INSIDE a container. WGDashboard and the Phobos
# panels do exactly that: they run their own wg, so `wg show` on the host reports
# only the host's interfaces and their peers are invisible. On one real host this
# hid every client device (phone, router) from the documentation.
#
# This walks running containers, finds those with /etc/wireguard mounted, and asks
# the wg that is actually inside them. Values are redacted like everything else.
if have docker; then
  section wireguard_in_containers
  containers=$(docker ps --format '{{.Names}}' 2>/dev/null | head -n 50)
  found_any=0
  for c in $containers; do
    # Does this container have a WireGuard config directory?
    if ! docker exec "$c" sh -c '[ -d /etc/wireguard ] && ls /etc/wireguard/*.conf 2>/dev/null | head -n1' >/dev/null 2>&1; then
      continue
    fi
    found_any=1
    printf -- '--- container %s\n' "$c"
    printf 'configs: '
    docker exec "$c" sh -c 'ls /etc/wireguard/ 2>/dev/null | tr "\n" " "' 2>&1 || true
    printf '\n'
    # `wg show all` inside the container. Fall back to `awg` for AmneziaWG images.
    if docker exec "$c" sh -c 'command -v wg >/dev/null 2>&1'; then
      docker exec "$c" wg show all 2>&1 || printf '[wg show failed in %s]\n' "$c"
    fi
    if docker exec "$c" sh -c 'command -v awg >/dev/null 2>&1'; then
      printf -- '--- %s: awg (AmneziaWG)\n' "$c"
      docker exec "$c" awg show all 2>&1 || printf '[awg show failed in %s]\n' "$c"
    fi
    # `ip -brief address` rows. Case matters: WGDashboard names its interface WG0
    # (uppercase), and AmneziaWG may use awg0. An earlier version matched only
    # lowercase and silently found nothing.
    docker exec "$c" sh -c 'ip -brief address 2>/dev/null | grep -Ei "^(wg|awg|tun)"' 2>&1 || true
    # Also record full `ip a` for those interfaces, since `ip -brief` hides the
    # MTU and noqueues that matter for a tunnel.
    docker exec "$c" sh -c 'ip a 2>/dev/null | grep -A2 -Ei "^[0-9]+: (wg|awg|tun)"' 2>&1 || true
  done
  if [ "$found_any" -eq 0 ]; then
    printf '[no container with /etc/wireguard found]\n'
  fi
  end_section wireguard_in_containers
fi
if have openvpn; then
  run openvpn_status openvpn --version
fi

# ---------------------------------------------------------------- security
run_if fail2ban_status fail2ban-client fail2ban-client status
run_if apparmor_status aa-status aa-status
run_if selinux_status  getenforce  getenforce

# ---------------------------------------------------------------- tls
section tls_certificates
if have openssl; then
  found=0
  for f in /etc/letsencrypt/live/*/fullchain.pem /etc/ssl/certs/*.pem /srv/*/acme/*.crt /etc/nginx/ssl/*.crt; do
    [ -f "$f" ] || continue
    found=1
    exp=$(openssl x509 -enddate -noout -in "$f" 2>/dev/null | cut -d= -f2)
    sub=$(openssl x509 -subject -noout -in "$f" 2>/dev/null | sed 's/^subject=//')
    printf '%s | expires=%s | %s\n' "$f" "$exp" "$sub"
  done
  [ "$found" -eq 0 ] && echo '[no certificate files found in common locations]'
else
  echo '[openssl not installed]'
fi
end_section tls_certificates

# ---------------------------------------------------------------- web servers
section web_server_configs
for d in /etc/nginx /etc/apache2 /etc/caddy /etc/traefik /srv/traefik /opt/traefik; do
  if [ -d "$d" ]; then
    echo "--- $d"
    $SUDO find "$d" -maxdepth 3 -type f \( -name '*.conf' -o -name '*.yml' -o -name '*.yaml' -o -name 'Caddyfile' \) 2>/dev/null | head -n 60
  fi
done
echo '--- nginx sites enabled'
ls -la /etc/nginx/sites-enabled/ 2>/dev/null || echo '[none]'
end_section web_server_configs

# ---------------------------------------------------------------- kernel tuning
section kernel_params
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter net.core.somaxconn vm.swappiness 2>/dev/null || echo '[sysctl unavailable]'
echo '--- limits'
grep -rhvE '^\s*(#|$)' /etc/security/limits.conf /etc/security/limits.d/ 2>/dev/null | head -n 40
end_section kernel_params

# ---------------------------------------------------------------- logins
section recent_access
echo '--- last logins'
last -n 15 2>/dev/null | head -n 20 || echo '[last unavailable]'
echo '--- failed auth count (last 500 lines)'
if [ "$SUDO_OK" -eq 1 ]; then $SUDO sh -c 'tail -n 500 /var/log/auth.log 2>/dev/null | grep -ci "failed password" || echo 0'; else echo '[requires sudo]'; fi
end_section recent_access

}

# ==============================================================================
#  REDACTION — last line of defence before the text can reach the repository
# ==============================================================================
redact() {
  awk '
    BEGIN { IGNORECASE = 1; inkey = 0 }

    # PEM private keys: drop the whole block.
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/ { inkey = 1; print "-----BEGIN PRIVATE KEY----- [REDACTED] -----END PRIVATE KEY-----"; next }
    inkey == 1 { if ($0 ~ /-----END [A-Z ]*PRIVATE KEY-----/) { inkey = 0 } ; next }

    # WireGuard / any private or preshared key, in BOTH the config-file form
    # ("PrivateKey = <base64>") and the `wg show` output form ("private key: <base64>").
    # Missing the colon form would leak the private key of every peer.
    # NOTE: no apostrophes may appear inside this awk program. Bash ends a
    # single-quoted string at the FIRST apostrophe, so one contraction in a comment
    # here silently truncates the program and breaks the whole script.
    /^[[:space:]]*(privatekey|presharedkey)[[:space:]]*=/ {
      sub(/=.*/, "= [REDACTED]"); print; next
    }
    /^[[:space:]]*private[[:space:]]+key[[:space:]]*:/ {
      sub(/:.*/, ": [REDACTED]"); print; next
    }
    /^[[:space:]]*preshared[[:space:]]+key[[:space:]]*:/ {
      sub(/:.*/, ": [REDACTED]"); print; next
    }

    # AmneziaWG obfuscation parameters. NOT keys, so key-oriented rules miss them,
    # but the set (jc/jmin/jmax/s1-s4/h1-h4 and the i1-i5 fake packets) is the
    # fingerprint of the tunnel: a DPI system holding these values can recognise the
    # connection and the obfuscation stops working. Must be stripped before commit.
    /^[[:space:]]*(jc|jmin|jmax|junk|s1|s2|s3|s4|h1|h2|h3|h4|i1|i2|i3|i4|i5)[[:space:]]*[:=]/ {
      sub(/[:=].*/, "= [REDACTED-AWG-PARAM]"); print; next
    }

    # AmneziaWG 2.0 prints more fingerprint fields: the header protection key
    # (base64), the padding range, and two switches. They are NOT keys in the
    # key= sense the earlier rules cover, and they do not sit on a single token,
    # so their names are matched here. A DPI system holding these can recognise
    # the connection and the obfuscation stops working.
    /^[[:space:]]*(header[[:space:]]+protection[[:space:]]+key|content[[:space:]]+padding[[:space:]]+addition|random[[:space:]]+trailers|disable[[:space:]]+cookies)[[:space:]]*[:=]/ {
      sub(/[:=].*/, "= [REDACTED-AWG-PARAM]"); print; next
    }

    # SECOND LINE OF DEFENCE for `compose_secret_hygiene`.
    #
    # That section never prints a literal secret: it prints
    #   secret_key=NAME ref=none verdict=LITERAL len=N
    # The section is built from grepped compose lines though, so a future edit
    # could reintroduce a path that prints the value. These rules make the marker
    # authoritative, so the guarantee does not depend on the section staying
    # perfect: a `ref=` that is not a `$variable` reference is masked, and
    # `env_keys=` (which should be NAMES only) loses anything after `=`.
    /^secret_key=/ {
      line = $0
      if (line !~ /ref=[$]/ && line !~ /ref=(none|nested-or-empty)/) {
        sub(/ref=[^[:space:]]*/, "ref=[REDACTED]", line)
      }
      # A fallback reference is already reduced to its variable name by the
      # section above, but if a fallback ever survives, drop it here too: the value
      # after the separator (`:-`, `:=`, `:?`, `:#`, `:%`, `:/`, `-`, `=`, `?`) is
      # exactly where a real secret hides.
      #
      # A single `sub`, NOT a `while` loop: a loop whose replacement still matches
      # the pattern would spin forever. The closing brace is part of the match so
      # no stray `}` is left behind.
      sub(/ref=[$][{][A-Za-z_][A-Za-z0-9_]*[:#%?\/=-][^}]*[}]/, "ref=[REDACTED-FALLBACK]", line)
      # SANCTIONED SHAPES ONLY. The section emits exactly these; anything else is a
      # value that leaked through a broken edit, and the whole line is masked.
      #
      # Testing found the case this exists for: `secret_key=REAL<TAB>hunter2`
      # matched none of the rules above and carried the secret out untouched,
      # because those rules only look at `ref=`.
      #
      # `verdict` is written in two cases by the section (LITERAL as a flag,
      # literal-placeholder as a word), so the pattern is case-insensitive.
      if (line ~ /^secret_key=[^[:space:]]+[[:space:]]+ref=[$][A-Za-z_][A-Za-z0-9_]*[[:space:]]*$/ \
       || line ~ /^secret_key=[^[:space:]]+[[:space:]]+ref=[$][{][A-Za-z_][A-Za-z0-9_]*[}][[:space:]]*$/ \
       || line ~ /^secret_key=[^[:space:]]+[[:space:]]+ref=nested-or-empty[[:space:]]*$/ \
       || line ~ /^secret_key=[^[:space:]]+[[:space:]]+ref=\[REDACTED[^]]*\][[:space:]]*$/) {
        print line; next
      }
      # `verdict=` lines carry a length and a verdict word, never a value.
      if (line ~ /^secret_key=[^[:space:]]+[[:space:]]+ref=none[[:space:]]+verdict=[A-Za-z][A-Za-z-]*[[:space:]]+len=[0-9]+[[:space:]]*$/) {
        print line; next
      }
      # Anything else: the name is kept, the rest is dropped. The name is what makes
      # the finding actionable, so the line is not discarded entirely.
      name = line
      sub(/^secret_key=/, "", name)
      sub(/[[:space:]].*$/, "", name)
      print "secret_key=" name " [REDACTED-UNRECOGNISED-FORM]"
      next
    }
    /^[[:space:]]*env_keys=/ {
      # `env_keys=A,B,C` names only. The NAMES must survive: they are what proves a
      # variable exists. Only a name that carries an `=` (i.e. a VALUE was grabbed
      # by mistake) loses its right-hand side.
      #
      # The first version masked `=...` globally, which turned the useful
      # `env_keys=DB_PASS=hunter2` into `env_keys=[REDACTED],TOKEN=[REDACTED]` and
      # destroyed the very names the line exists to report.
      line = $0
      sub(/^[[:space:]]*env_keys=/, "", line)
      out = ""
      n = split(line, parts, ",")
      for (i = 1; i <= n; i++) {
        item = parts[i]
        p = index(item, "=")
        if (p > 0) item = substr(item, 1, p - 1)
        out = (i == 1) ? item : out "," item
      }
      print "env_keys=" out; next
    }

    # key = value / key: value where the key name looks secret
    {
      line = $0
      # `_key=` and `KEY=` требуют границы слова, иначе `primary_key=123` и
      # `monkey=abc` попадают под правило: секрета в них нет, а имя содержит `key=`.
      # Границу задаёт `[^[:alnum:]_]` перед ключом, плюс отдельный случай начала
      # строки. Иначе получалось ложное срабатывание на каждом `foreign_key=`.
      #
      # `_key=` and `KEY=` need a word boundary: `primary_key=123` and `monkey=abc`
      # hold no secret yet contain `key=`. The boundary is `[^[:alnum:]_]`, with the
      # start-of-line case handled separately.
      if (line ~ /(password|passwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|bearer|credential)/ \
          || line ~ /(^|[^[:alnum:]_])(_key|KEY)=/) {
        # ЗНАЧЕНИЯ В КАВЫЧКАХ ОБРАБАТЫВАЮТСЯ ПЕРВЫМИ. Правило `=[^[:space:]]+`
        # останавливается на первом пробеле, поэтому `password: "my secret pass"`
        # превращалось в `password: [REDACTED] secret pass"` — остаток секрета
        # уходил в документацию. Кавычки снимают эту проблему: правило забирает всё
        # до закрывающей кавычки, пробелы внутри не важны.
        #
        # QUOTED VALUES FIRST. `=[^[:space:]]+` stops at the first space, so
        # `password: "my secret pass"` became `password: [REDACTED] secret pass"` —
        # the rest of the secret leaked into the documentation. Matching the closing
        # quote takes the whole value, spaces included.
        #
        # Одинарная кавычка записана как \x27: буквальный апостроф внутри
        # awk-программы в одинарных кавычках разрывает строку bash, и чётное число
        # таких апострофов ломает скрипт «случайно работающим» образом.
        # A literal apostrophe is written \x27: inside a single-quoted awk program a
        # real one terminates the bash string, and an even count merely hides it.
        gsub(/=[[:space:]]*"[^"]*"/, "=[REDACTED]", line)
        gsub(/=[[:space:]]*\x27[^\x27]*\x27/, "=[REDACTED]", line)
        gsub(/:[[:space:]]*"[^"]*"/, ": [REDACTED]", line)
        gsub(/:[[:space:]]*\x27[^\x27]*\x27/, ": [REDACTED]", line)
        # mask only the value part, keep the key so the doc still shows what exists
        gsub(/=[^[:space:]]+/, "=[REDACTED]", line)
        # Two rules instead of one, so a URL SURVIVES while key:value stays covered.
        #
        # The single rule `:[[:space:]]*[^[:space:]]+` also matched the `://` of every
        # URL, so a line mentioning a token AND a URL came out as
        # "https: [REDACTED]" — the URL was destroyed and the reader lost the very
        # context the audit exists to record. Requiring a SPACE (`:[[:space:]]+`) fixes
        # the URL but stops covering `key:value` with no space, which is normal in YAML
        # flow style and JSON — a real credential would then be committed.
        #
        # Splitting it avoids both: the first rule handles the spaced form, the second
        # the unspaced one, and neither can match `://` because the character after
        # that colon is `/`. POSIX awk has no backreferences in a gsub replacement, so
        # one rule with a capture group is not available.
        gsub(/: [^[:space:]]+/, ": [REDACTED]", line)
        gsub(/:[^/[:space:]][^[:space:]]*/, ": [REDACTED]", line)
        gsub(/Bearer [A-Za-z0-9._-]+/, "Bearer [REDACTED]", line)
        print line
        next
      }
      # user:password@host URLs
      if (line ~ /:\/\/[^\/@:]+:[^\/@]+@/) { gsub(/:\/\/[^\/@:]+:[^\/@]+@/, "://[REDACTED]@", line); print line; next }
      # long base64/hex blobs that smell like keys (44-char base64 ending in a pad
      # character, with no spaces). No apostrophes may appear in this program: bash
      # ends a single-quoted string at the first one, so a pair silently splits the
      # program and an odd count breaks the script outright.
      if (line ~ /^[A-Za-z0-9+\/]{40,64}=?$/ && line !~ /[[:space:]]/) { print "[REDACTED key-like value]"; next }
      print line
    }
  ' | sed -E \
      -e 's/("(password|passwd|secret|token|api_key|apikey|private_key)"[[:space:]]*:[[:space:]]*")[^"]*/\1[REDACTED]/gI' \
      -e 's/((PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY)=)[^[:space:]]*/\1[REDACTED]/gI' \
      -e 's/(^|[^[:alnum:]_])(KEY=)[^[:space:]]*/\1\2[REDACTED]/g' \
      -e 's/(^|[^[:alnum:]_])("?)(jc|jmin|jmax|junk|s[1-4]|h[1-4]|i[1-5])"?([[:space:]]*[:=][[:space:]]*)[^[:space:],}"]+/\1\2\3\4[REDACTED-AWG-PARAM]/g' \
      -e 's/(^|[^[:alnum:]_])("?)(header protection key|content padding addition|random trailers|disable cookies)"?([[:space:]]*[:=][[:space:]]*)[^[:space:],}"]+/\1\2\3\4[REDACTED-AWG-PARAM]/gI'
}

# ПОЧЕМУ ПОСЛЕДНИЕ ДВА ПРАВИЛА.
#   `KEY=` без границы слова режет `primary_key=123` и `monkey=abc`: в них нет
#   секрета, но имя содержит `KEY=`. Граница `(^|[^[:alnum:]_])` требует, чтобы
#   перед `KEY=` не было буквы, цифры или подчёркивания.
#
#   Параметры AmneziaWG (jc/jmin/jmax/s1-s4/h1-h4/i1-i5) обычно стоят отдельной
#   строкой, и правило awk их ловит. ВСТРОЕННЫЕ формы — JSON (`"jc": 3`) или
#   YAML-поток (`{jc: 3, jmin: 10}`) — отдельной строкой не являются, поэтому
#   раньше проходили насквозь. Эти значения и есть отпечаток туннеля для DPI.
#
# WHY THE LAST TWO RULES.
#   A bare `KEY=` also matches `primary_key=123` and `monkey=abc`, which hold no
#   secret. The boundary `(^|[^[:alnum:]_])` requires no letter/digit/underscore
#   before it.
#
#   AmneziaWG parameters normally sit on their own line, which the awk rule catches.
#   INLINE forms — JSON (`"jc": 3`) or flow YAML (`{jc: 3, jmin: 10}`) — are not a
#   line of their own, so they passed through untouched. Those values are the DPI
#   fingerprint of the tunnel.

# ==============================================================================
#  MAIN
# ==============================================================================
main() {
  collect
  # The summary is built AFTER collection, so the counts are complete. The explicit
  # length checks keep the loops correct even when no section failed or was skipped,
  # which is the common case on a clean host.
  printf '\n@@@SUMMARY@@@\n'
  printf 'failed_sections=%s\n' "${#FAILED_SECTIONS[@]}"
  if [ "${#FAILED_SECTIONS[@]}" -gt 0 ]; then
    for s in "${FAILED_SECTIONS[@]}"; do printf 'failed=%s\n' "$s"; done
  fi
  printf 'skipped_sections=%s\n' "${#SKIPPED_SECTIONS[@]}"
  if [ "${#SKIPPED_SECTIONS[@]}" -gt 0 ]; then
    for s in "${SKIPPED_SECTIONS[@]}"; do printf 'skipped=%s\n' "$s"; done
  fi
  printf '@@@END SUMMARY@@@\n'
}

# Emit the audit, honouring --out. Writing inside the script (rather than relying on
# the caller's redirection) means --out and > produce identical bytes.
emit() {
  if [ "$REDACT" -eq 1 ]; then
    main | redact
  else
    if [ -n "$OUTFILE" ]; then
      echo "[WARNING] refusing to write unredacted output with --out: redirect with > instead." >&2
      exit 1
    fi
    main
    printf '\n[WARNING] --raw output is NOT redacted. Do not commit this file.\n' >&2
  fi
}

if [ -n "$OUTFILE" ]; then
  # Write to a temporary file first so a failure cannot leave a half-written audit
  # that looks like a complete one and gets committed as if it were real.
  tmp_out="${OUTFILE}.partial.$$"
  if emit > "$tmp_out"; then
    if mv -f "$tmp_out" "$OUTFILE"; then
      printf 'audit written to %s\n' "$OUTFILE" >&2
    else
      rm -f "$tmp_out"
      printf 'could not write %s\n' "$OUTFILE" >&2
      exit 2
    fi
  else
    status=$?
    rm -f "$tmp_out"
    if [ "$status" -eq 1 ]; then
      printf '%s was not written: --out refuses unredacted output.\\n' "$OUTFILE" >&2
    else
      printf 'collection failed (exit %s); %s not written\\n' "$status" "$OUTFILE" >&2
    fi
    exit 2
  fi
else
  emit
fi
