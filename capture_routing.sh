#!/usr/bin/env bash
# ==============================================================================
#  capture_routing.sh — сохранить конфигурацию policy-based routing в репозиторий
#
#  Зачем / Why
#  -----------
#  Маршрутизацией может управлять не wg-quick, а собственные скрипты владельца
#  (например network-routing-auto + network-routing-refresh) вместе с ipset и
#  netfilter-persistent. Такие скрипты существуют только на диске, у которого нет
#  бэкапа: при переустановке хоста маршрутизация не восстановится.
#
#  Этот скрипт снимает всё необходимое для восстановления и складывает в файлы,
#  которые можно положить в git рядом с документацией.
#
#  Routing may be driven by the owner's own scripts plus ipset and
#  netfilter-persistent rather than by wg-quick. Nothing is backed up. This
#  captures the full picture so a rebuild is possible.
#
#  Использование / Usage:
#     ./capture_routing.sh                    # вывод в ./routing-capture/
#     ./capture_routing.sh --out /path/dir
#     ./capture_routing.sh --stdout           # всё в stdout, без файлов
#
#  Секретов здесь нет — только адреса, правила и имена наборов.
#  No secrets: addresses, rules and set names only.
#
#  Exit codes: 0 ok, 1 usage error, 2 write failure.
# ==============================================================================
set -o pipefail

OUTDIR="routing-capture"
TO_STDOUT=0
SUDO=""
SUDO_OK=0

while [ $# -gt 0 ]; do
  case "$1" in
    --out)    shift; OUTDIR="${1:-}" ;;
    --stdout) TO_STDOUT=1 ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""; SUDO_OK=1
elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
  SUDO="sudo -n"; SUDO_OK=1
fi

have() { command -v "$1" >/dev/null 2>&1; }

# Запустить команду, если инструмент есть; иначе честно записать, что нет.
try() {
  local tool="$1"; shift
  if ! have "$tool"; then
    printf '# [%s не установлен / not installed]\n' "$tool"
    return 0
  fi
  if [ "$SUDO_OK" -eq 1 ] && [ -n "$SUDO" ]; then
    $SUDO "$@" 2>&1 || printf '# [команда завершилась с ошибкой / command failed: %s]\n' "$*"
  else
    "$@" 2>&1 || printf '# [нужен root или NOPASSWD sudo / needs root: %s]\n' "$*"
  fi
}

# ------------------------------------------------------------------------------
#  Редакция / Redaction
#
#  Скрипты маршрутизации — код владельца, но в них могут оказаться токены
#  (Telegram API, ключи панелей). Поэтому всё, что выводится, проходит через
#  фильтр: значения секретных параметров заменяются на [REDACTED].
#
#  Routing scripts are the owner's code, but they can embed tokens. Everything
#  printed goes through this filter first.
# ------------------------------------------------------------------------------
redact() {
  awk '
    BEGIN { IGNORECASE = 1; skip = 0 }

    # PEM-ключи целиком / whole PEM blocks
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/ { print "[REDACTED PEM BLOCK]"; skip = 1; next }
    skip == 1 { if ($0 ~ /-----END [A-Z ]*PRIVATE KEY-----/) skip = 0; next }

    # WireGuard: обе формы записи / both spellings
    /^[[:space:]]*(privatekey|presharedkey)[[:space:]]*=/ {
      sub(/=.*/, "= [REDACTED]"); print; next
    }
    /^[[:space:]]*private[[:space:]]+key[[:space:]]*:/ {
      sub(/:.*/, ": [REDACTED]"); print; next
    }
    /^[[:space:]]*preshared[[:space:]]+key[[:space:]]*:/ {
      sub(/:.*/, ": [REDACTED]"); print; next
    }

    # AmneziaWG: параметры обфускации. ЭТО НЕ КЛЮЧИ, поэтому правила выше их не
    # ловят, но набор jc/jmin/jmax/s1-s4/h1-h4 и поддельные пакеты i1-i5 — это
    # ОТПЕЧАТОК туннеля: DPI, зная эти значения, распознаёт соединение, и
    # обфускация перестаёт работать. Утечка хуже, чем утечка открытого ключа.
    #
    # AmneziaWG obfuscation parameters. NOT keys, so the rules above miss them, but
    # the set (jc/jmin/jmax/s1-s4/h1-h4 and the i1-i5 fake packets) IS the tunnel
    # fingerprint: a DPI system holding these can recognise the connection and the
    # obfuscation stops working. This rule is the same one collect.sh carries.
    /^[[:space:]]*(jc|jmin|jmax|junk|s1|s2|s3|s4|h1|h2|h3|h4|i1|i2|i3|i4|i5)[[:space:]]*[:=]/ {
      sub(/[:=].*/, "= [REDACTED-AWG-PARAM]"); print; next
    }

    # AmneziaWG 2.0 prints more fingerprint fields: the header protection key
    # (base64), the padding range, and two switches. They are NOT keys in the
    # key= sense the earlier rules cover, and they do not sit on a single token,
    # so their names are matched here. Collect.sh carries the same rule.
    /^[[:space:]]*(header[[:space:]]+protection[[:space:]]+key|content[[:space:]]+padding[[:space:]]+addition|random[[:space:]]+trailers|disable[[:space:]]+cookies)[[:space:]]*[:=]/ {
      sub(/[:=].*/, "= [REDACTED-AWG-PARAM]"); print; next
    }

    {
      line = $0

      # URL с учётными данными / credentials embedded in a URL
      if (line ~ /:\/\/[^\/@:]+:[^\/@]+@/) {
        gsub(/:\/\/[^\/@:]+:[^\/@]+@/, "://[REDACTED]@", line)
      }

      # Секретные параметры: имя оставляем, значение вырезаем. Используются
      # только переносимые конструкции POSIX awk (без \1 в replacement).
      # Secret-looking assignments: keep the name, drop the value.
      if (line ~ /(password|passwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|auth[_-]?token|bearer|credential)/) {
        # ЗНАЧЕНИЯ В КАВЫЧКАХ — ПЕРВЫМИ. `=[^[:space:]]+` обрывается на первом
        # пробеле, поэтому `password: "my secret pass"` оставляло
        # `password: [REDACTED] secret pass"` — остаток секрета попадал в вывод.
        # Кавычки забирают значение целиком. См. collect.sh: там то же правило.
        # Одинарная кавычка записана как \x27, иначе апостроф разорвал бы
        # awk-программу в одинарных кавычках.
        #
        # QUOTED VALUES FIRST: `=[^[:space:]]+` stops at the first space and left
        # half the secret behind. Matching the closing quote takes the whole value.
        gsub(/=[[:space:]]*"[^"]*"/, "=[REDACTED]", line)
        gsub(/=[[:space:]]*\x27[^\x27]*\x27/, "=[REDACTED]", line)
        gsub(/:[[:space:]]*"[^"]*"/, ": [REDACTED]", line)
        gsub(/:[[:space:]]*\x27[^\x27]*\x27/, ": [REDACTED]", line)
        gsub(/=[^[:space:]]+/, "=[REDACTED]", line)
        # See collect.sh: a single `:[[:space:]]*[^[:space:]]+` also ate the `://` of
        # every URL, destroying the context. Two rules cover key:value with and
        # without a space and cannot match `://`.
        gsub(/: [^[:space:]]+/, ": [REDACTED]", line)
        gsub(/:[^/[:space:]][^[:space:]]*/, ": [REDACTED]", line)
        gsub(/"[^"]{12,}"/, "\"[REDACTED]\"", line)
        gsub(/Bearer[[:space:]]+[A-Za-z0-9._-]+/, "Bearer [REDACTED]", line)
      }

      print line
    }
  '
}

emit() {
  printf '=== host ===\n'; hostname; date -u '+%Y-%m-%dT%H:%M:%SZ'
  printf '\n=== systemd units (как они запускаются) ===\n'
  try systemctl systemctl cat network-routing-auto.service network-routing-refresh.service network-routing-refresh.timer rc-local.service 2>/dev/null
  printf '\n=== ip rule: policy routing ===\n'
  try ip ip rule show
  printf '\n=== ip route, все таблицы ===\n'
  try ip ip route show table all
  printf '\n=== ipset ===\n'
  try ipset ipset list
  printf '\n=== nftables ruleset ===\n'
  try nft nft list ruleset
  printf '\n=== iptables (если применимо) ===\n'
  try iptables iptables-save
  printf '\n=== interfaces и адреса ===\n'
  try ip ip -brief address
  printf '\n=== WireGuard ===\n'
  try wg wg show all
  printf '\n=== конфиги WireGuard: только имена файлов, содержимое = секреты ===\n'
  if [ -d /etc/wireguard ]; then ls -la /etc/wireguard/; else echo '[нет /etc/wireguard]'; fi
  printf '\n=== /etc/network/interfaces* и netplan ===\n'
  for f in /etc/network/interfaces /etc/network/interfaces.d/* /etc/netplan/*.yaml; do
    [ -f "$f" ] && { printf -- '--- %s\n' "$f"; cat "$f"; }
  done
  printf '\n=== rc.local ===\n'
  [ -f /etc/rc.local ] && cat /etc/rc.local || echo '[нет /etc/rc.local]'
  printf '\n=== маршрутные скрипты в типовых местах ===\n'
  for d in /usr/local/bin /usr/local/sbin /opt /root; do
    [ -d "$d" ] && find "$d" -maxdepth 3 -type f \
      \( -name '*routing*' -o -name '*route*' -o -name '*wg*' -o -name '*phobos*' \) \
      2>/dev/null | head -n 40
  done

  # Сами скрипты — то, чего не хватает для восстановления. Это код владельца,
  # а не секреты: ключи лежат в /etc/wireguard, который здесь только листается.
  # The scripts themselves: this is the part that cannot be rebuilt. They are the
  # owner's code, not credentials — keys live in /etc/wireguard, listed by name only.
  printf '\n=== содержимое маршрутных скриптов (для восстановления) ===\n'
  for f in /usr/local/bin/router.sh \
           /usr/local/bin/dns-routing.sh \
           /usr/local/bin/update-dnsmasq-routes.sh \
           /etc/rc.local \
           /root/wire-dash/scripts/wg0_post_up.sh \
           /root/wire-dash/scripts/wg0_post_down.sh; do
    if [ -f "$f" ]; then
      printf '\n--- %s ---\n' "$f"
      cat "$f" 2>/dev/null || printf '# [не читается: нужен root]\n'
    fi
  done

  printf '\n=== Phobos: конфиг обфускатора (без ключей) ===\n'
  if [ -f /opt/Phobos/wg-obfuscator.conf ]; then
    # Показать только ключи параметров, значения скрыть.
    sed -E 's/(=).*/\1<значение скрыто>/' /opt/Phobos/wg-obfuscator.conf 2>/dev/null \
      || printf '# [не читается]\n'
  else
    printf '[нет /opt/Phobos/wg-obfuscator.conf]\n'
  fi
}

if [ "$TO_STDOUT" -eq 1 ]; then
  emit | redact
  exit 0
fi

if ! mkdir -p "$OUTDIR" 2>/dev/null; then
  echo "cannot create $OUTDIR" >&2
  exit 2
fi

# Всё, что пишется, проходит через фильтр секретов: в скриптах могут быть токены.
# Everything written passes through the secret filter.
TARGET="$OUTDIR/routing-$(hostname -s 2>/dev/null || echo host).txt"
if emit | redact > "$TARGET"; then
  printf 'routing configuration captured to %s\n' "$TARGET" >&2
  printf 'NOTE: redaction is best-effort. ALWAYS verify before committing:\n' >&2
  printf '      python tools/check_secrets.py %s\n' "$TARGET" >&2
else
  echo "failed to write $TARGET" >&2
  exit 2
fi
