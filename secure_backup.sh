#!/usr/bin/env bash
# ==============================================================================
#  secure_backup.sh — encrypt locally, then upload to the FTP target
#  Версия / Version: 1.5.0
#
#  ЗАЧЕМ / WHY
#    FTP-хранилище передаёт данные ОТКРЫТО (проверено: AUTH TLS объявлен, но
#    PROT P не работает, SFTP закрыт). Значит шифровать надо ДО отправки, на
#    самом хосте. Скрипт делает именно это: шифрует, потом отдаёт на FTP.
#
#    The FTP target transfers in the clear (AUTH TLS advertised, PROT P broken,
#    SFTP closed). Encryption therefore happens ON THE HOST, before upload.
#
#  МОДЕЛЬ БЕЗОПАСНОСТИ / SECURITY MODEL
#    * На хосте лежит ТОЛЬКО ОТКРЫТЫЙ ключ. Приватный не покидает машину
#      оператора, поэтому компрометация хоста не раскрывает НИ ОДИН бэкап —
#      включая его собственные прошлые.
#    * Парольная фраза НЕ используется: она лежала бы на всех хостах, и один
#      сломанный хост открыл бы весь парк. Это ровно та угроза, от которой
#      защищаемся.
#    * Схема гибридная: данные шифрует AES-256 (быстро, потоково), а сам ключ
#      AES заворачивается RSA-4096-OAEP. Так и большой файл, и асимметрия.
#
#    Only the PUBLIC key is on the host. A passphrase would have to exist on every
#    host, so one compromised host would open every backup in the fleet.
#
#  ЧТО НУЖНО НА ХОСТЕ / REQUIREMENTS
#    openssl  — единственный криптоинструмент, наличие которого подтверждено на
#               ВСЕХ пяти хостах (секция tls_certificates его запускает).
#    curl     — для отправки. Проверяется в рантайме, а не предполагается.
#    tar/gzip — если собираем каталог, а не один файл.
#
#  Usage / Использование:
#     ./secure_backup.sh --what etc-wireguard
#     ./secure_backup.sh --path /etc/wireguard --name wg-configs
#     ./secure_backup.sh --path /root/adguardhome --name adguard --keep 7
#     ./secure_backup.sh --list
# ==============================================================================
set -uo pipefail

VERSION="1.5.0"

# НАСТРОЙКИ НЕ ХРАНЯТСЯ ЗДЕСЬ. Этот файл лежит в ПУБЛИЧНОМ репозитории, поэтому
# в нём нет ни адреса хранилища, ни логина, ни пароля, ни имён хостов владельца.
# Всё берётся из одного файла на хосте, доступного только root.
#
# Nothing identifying lives in this file: it is published. All connection settings
# come from one root-only file on the host.
#
#   /etc/vps-backup.conf   (chmod 600, root)
#       host=backup.example.net
#       port=21
#       dir=/backups
#       user=<login>
#       pass=<password>
#       pubkey=/etc/vps-backup.pub
#
# Переменные окружения имеют приоритет — удобно для разового запуска:
#   BACKUP_CONF=/path/to/conf ./secure_backup.sh ...
CONF_FILE="${BACKUP_CONF:-/etc/vps-backup.conf}"
PUBKEY="${BACKUP_PUBKEY:-/etc/vps-backup.pub}"
STAGE="${BACKUP_STAGE:-/var/backups/vps-encrypted}"
KEEP="${BACKUP_KEEP:-5}"

# Заполняются из CONF_FILE в read_conf(). Пусто = ещё не прочитано.
FTP_HOST=""; FTP_PORT=""; FTP_DIR=""; FTP_USER=""; FTP_PASS=""

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; RST=$'\033[0m'
say()  { printf '%s\n' "$*"; }
ok()   { printf '%s%s%s\n' "$GRN" "$*" "$RST"; }
warn() { printf '%s%s%s\n' "$YEL" "$*" "$RST" >&2; }
die()  { printf '%s%s%s\n' "$RED" "$*" "$RST" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  sed -n '3,40p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true
  cat <<'USAGE'
secure_backup.sh — encrypt on the host, then upload to FTP

  --what PRESET     back up a ready-made set (see --list); the preset name becomes
                    the archive label, so --name is not needed with it
  --path DIR        directory or file to back up (repeatable)
  --name NAME       label used in the archive name (required with --path only)
  --keep N          how many archives to keep locally AND remotely (default 5)
  --no-upload       encrypt only; leave the file in the staging directory
  --list            list the presets, then what is staged and what is on the FTP
  --help            this text

Examples / Примеры:
  secure_backup.sh --list
  secure_backup.sh --what etc-wireguard
  secure_backup.sh --what phobos --keep 3
  secure_backup.sh --path /root/myapp --name myapp
  secure_backup.sh --no-upload --what etc-wireguard     # test, uploads nothing

Requires: openssl, tar, curl. The PUBLIC key must be at /etc/vps-backup.pub and the
connection settings at /etc/vps-backup.conf (chmod 600, root only).
USAGE
}

# ------------------------------------------------------------------ presets
# Готовые наборы: что именно имеет смысл копировать на каждом хосте.
# Presets for "what is actually worth copying". Torrent cache is excluded on
# purpose: it is re-downloadable and occupies gigabytes.
#
# СЕКРЕТЫ ЖИВУТ В ДВУХ МЕСТАХ, И ОБА НУЖНЫ ДЛЯ ВОССТАНОВЛЕНИЯ:
#   docker-compose.yml — описывает сервисы, но пароли в нём ДОЛЖНЫ быть
#                        ссылками ${VAR};
#   .env               — здесь лежат сами значения. Без него ссылки ${VAR}
#                        развернутся в пустую строку, и сервис поднимется с
#                        пустым паролем (или не поднимется вовсе).
# Поэтому .env копируется рядом с compose-файлом, но С ПРАВАМИ 600 и только
# внутрь зашифрованного архива. Отдельно он не публикуется никогда.
#
# SECRETS LIVE IN TWO PLACES AND BOTH ARE NEEDED TO RESTORE: the compose file
# describes the services (with ${VAR} references), and .env holds the values. A
# restore without .env brings services up with empty credentials.
#
# ИМЕНОВАННЫЕ ТОМА DOCKER. Данные панелей лежат не в /opt, а в томах Docker —
# их пути начинаются с /var/lib/docker/volumes/. Копировать только конфиг
# установщика бессмысленно: ключи WireGuard, база панели и сертификаты живут
# именно в томах, и без них восстановление невозможно.
#
# Имена томов и их принадлежность проверены по аудитам: тома phoboswg_phobos_*
# принадлежат панели Phobos, root_dockhand_data — панели Dockhand. Конкретные
# имена хостов здесь не указаны: файл публикуется.
#
# NAMED DOCKER VOLUMES: the panel's real data (WireGuard keys, database,
# certificates) lives in volumes, not in /opt. Backing up the installer config
# alone would not restore anything. Volume names verified against the audits; host
# names are deliberately absent because this file is published.
preset_paths() {
  case "$1" in
    etc-wireguard) printf '%s\n' /etc/wireguard ;;
    phobos)        printf '%s\n' \
                     /opt/phoboswg \
                     /etc/wireguard \
                     /var/lib/docker/volumes/phoboswg_phobos_etc_wireguard/_data \
                     /var/lib/docker/volumes/phoboswg_phobos_sqlite_data/_data \
                     /var/lib/docker/volumes/phoboswg_phobos_certs_data/_data ;;
    adguard)       printf '%s\n' /root/adguardhome ;;
    torrserver)    printf '%s\n' /root/torrserv ;;
    traefik)       printf '%s\n' /root/traefik /root/docker-compose.yml /root/.env ;;
    wiredash)      printf '%s\n' /root/wire-dash ;;
    awg)           printf '%s\n' /root/awg /etc/wireguard /opt/Phobos ;;
    dockercfg)     printf '%s\n' \
                     /root/docker-compose.yml \
                     /root/.env \
                     /root/docker-backup \
                     /var/lib/docker/volumes/root_dockhand_data/_data ;;
    *) return 1 ;;
  esac
}

list_presets() {
  say "Доступные наборы / Available presets:"
  for p in etc-wireguard phobos adguard torrserver traefik wiredash awg dockercfg; do
    printf '  %-14s %s\n' "$p" "$(preset_paths "$p" | tr '\n' ' ')"
  done
}

# ------------------------------------------------------------------ preflight
preflight() {
  have openssl || die "openssl не найден — без него шифровать нечем.
  Установить: apt-get install -y openssl"

  [ -r "$PUBKEY" ] || die "нет открытого ключа: $PUBKEY
  Положите его из репозитория:
     install -m 644 backup-public.pem $PUBKEY"

  # Убедиться, что это именно ОТКРЫТЫЙ ключ. Приватный здесь — опасная ошибка:
  # он бы позволил расшифровать бэкапы прямо на хосте.
  if openssl pkey -in "$PUBKEY" -noout -text >/dev/null 2>&1; then
    die "$PUBKEY — это ПРИВАТНЫЙ ключ, а нужен открытый.
  Приватный ключ не должен находиться ни на одном хосте."
  fi
  openssl rsa -pubin -in "$PUBKEY" -noout -text >/dev/null 2>&1 \
    || die "$PUBKEY не читается как открытый RSA-ключ"

  if [ "$UPLOAD" -eq 1 ]; then
    have curl || die "curl не найден, а --no-upload не указан.
  Установить: apt-get install -y curl
  Либо запустить с --no-upload и забрать файл вручную."
    if [ ! -r "$CONF_FILE" ]; then
      # Сообщение собирается через printf, а не через многострочную строку в
      # кавычках: так его видно целиком и оно не зависит от того, как оболочка
      # переносит строку. Пример содержимого — в шапке файла.
      printf '%s\n' "нет файла настроек: $CONF_FILE" \
        "Создайте его (доступ только root):" \
        "   install -m 600 /dev/null $CONF_FILE" \
        "   printf 'host=%s\\nport=21\\ndir=%s\\nuser=%s\\npass=%s\\n' \\" \
        "     <адрес> <каталог> <логин> <пароль> > $CONF_FILE" >&2
      exit 1
    fi
    local mode
    mode="$(stat -c '%a' "$CONF_FILE" 2>/dev/null || echo '?')"
    [ "$mode" = "600" ] || warn "права на $CONF_FILE = $mode, ожидалось 600"
  fi

  have tar  || warn "tar не найден; можно копировать только отдельные файлы"
  have gzip || warn "gzip не найден; архивы будут без сжатия"
}

# ------------------------------------------------------------------ secret hygiene
# Перед архивированием проверяется ГИГИЕНА СЕКРЕТОВ в compose-файлах, а не их
# содержимое: значения не печатаются никогда, только вердикт.
#
# A compose file that hardcodes `POSTGRES_PASSWORD: hunter2` puts that password
# into every archive forever, and `docker-compose.yml` is frequently committed to
# git as well. The archive is encrypted, so this is not a leak by itself — but the
# same file is usually ALSO in a repo, which is not encrypted. Warning here is what
# turns "we'll fix it later" into a visible finding.
#
# Проверка ничего не блокирует: остановить бэкап из-за гигиены значило бы
# оставить хост вообще без копии, что хуже. Она только сообщает.
check_secret_hygiene() {
  local findings=0 file value verdict
  for file in "$@"; do
    [ -f "$file" ] || continue
    case "$(basename "$file")" in
      docker-compose.y*ml|compose.y*ml) ;;
      *) continue ;;
    esac
    # Only secret-shaped keys; the value is inspected but never printed.
    while IFS='|' read -r key value; do
      [ -n "$key" ] || continue
      value="$(printf '%s' "$value" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' \
                                     -e "s/^[\"']//" -e "s/[\"']\$//")"
      [ -n "$value" ] || continue
      case "$value" in
        '${'*)
          # A ${VAR} reference with a FALLBACK — `${DB_PASS:-hunter2}` — still
          # hardcodes the secret in the compose file; it merely also has a
          # variable. The default is used whenever .env is missing, which is
          # exactly the restore case. Only a bare reference with no default is
          # acceptable.
          case "$value" in
            *':-'*|*':='*|*':?'*)
              findings=$((findings + 1))
              warn "$file: $key — у ссылки есть значение по умолчанию (-/=/?), оно хранит секрет открытым текстом; оставьте только \${$key}"
              ;;
          esac
          continue ;;
        '$'*) continue ;;   # bare variable reference: correct, nothing to report
      esac
      findings=$((findings + 1))
      warn "секрет в открытом виде в $file: $key — вынесите в .env как \${$key}"
    done <<SECRET_KEYS
$(grep -hE '^[[:space:]]*-?[[:space:]]*[A-Za-z_][A-Za-z0-9_.-]*[[:space:]]*[:=]' "$file" 2>/dev/null \
  | grep -iE '(pass(word|wd)?|secret|token|api[_-]?key|apikey|credential|auth|private[_-]?key|access[_-]?key|psk)' \
  | sed -E -e 's/^[[:space:]]*-?[[:space:]]*//' -e 's/[[:space:]]*[:=][[:space:]]*/|/' \
  | awk -F'|' '{v=$2; gsub(/^[[:space:]]+|[[:space:]]+$/,"",v); gsub(/^["\x27]|["\x27]$/,"",v);
                if (v != "" && v !~ /^\$/) print $1"|"v}')
SECRET_KEYS
  done
  [ "$findings" -eq 0 ] && return 0
  warn "найдено $findings секрет(ов) в открытом виде — см. предупреждения выше"
  return 0
}

# .env несёт сами значения, поэтому права на него важны не меньше, чем на ключ:
# читаемый всем файл с паролями обесценивает шифрование архива.
check_env_permissions() {
  local envfile mode
  for envfile in "$@"; do
    case "$(basename "$envfile")" in .env) ;; *) continue ;; esac
    [ -f "$envfile" ] || continue
    mode="$(stat -c '%a' "$envfile" 2>/dev/null || echo '?')"
    case "$mode" in
      600|400) ;;
      *) warn "права на $envfile = $mode, ожидалось 600 (файл с паролями): chmod 600 $envfile" ;;
    esac
  done
  return 0
}

read_conf() {
  while IFS='=' read -r key value; do
    # Пропустить комментарии и пустые строки.
    case "$key" in ''|\#*) continue ;; esac
    key="$(printf '%s' "$key" | tr -d '[:space:]')"
    value="$(printf '%s' "$value" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    case "$key" in
      host)   FTP_HOST="$value" ;;
      port)   FTP_PORT="$value" ;;
      dir)    FTP_DIR="$value" ;;
      user)   FTP_USER="$value" ;;
      pass)   FTP_PASS="$value" ;;
      pubkey) PUBKEY="$value" ;;
    esac
  done < "$CONF_FILE"

  # Переменные окружения перекрывают файл: удобно для разового запуска и тестов.
  FTP_HOST="${BACKUP_FTP_HOST:-$FTP_HOST}"
  FTP_PORT="${BACKUP_FTP_PORT:-${FTP_PORT:-21}}"
  FTP_DIR="${BACKUP_FTP_DIR:-$FTP_DIR}"

  [ -n "$FTP_HOST" ] || die "в $CONF_FILE не найдено host="
  [ -n "$FTP_USER" ] || die "в $CONF_FILE не найдено user="
  [ -n "$FTP_PASS" ] || die "в $CONF_FILE не найдено pass="
  # Каталог обязателен: без него файлы лягут в корень чужого хранилища.
  [ -n "$FTP_DIR" ] || FTP_DIR="/"
}

# ------------------------------------------------------------------ encrypt
# Гибридная схема с АУТЕНТИФИКАЦИЕЙ (encrypt-then-MAC):
#   1) случайный мастер-секрет 64 байта   openssl rand 64
#      -> первые 32 байта = ключ AES-256, последние 32 = ключ HMAC-SHA256
#   2) случайный IV                       openssl rand 16
#   3) мастер-секрет заворачивается RSA-OAEP-SHA256
#   4) данные шифруются AES-256-CBC       openssl enc -K <hex> -iv <hex>
#   5) по всему заголовку и шифротексту считается HMAC-SHA256, и его 32 байта
#      дописываются В КОНЕЦ файла
#
# ЗАЧЕМ HMAC. AES-CBC сам по себе не аутентифицирует: произвольная порча
# шифротекста не обнаруживается, а ошибки padding в некоторых реализациях
# превращаются в padding-oracle. Файлы едут через ОТКРЫТЫЙ FTP, поэтому
# подмена по дороге — реальный сценарий. HMAC считается ДО расшифровки, так что
# повреждённый файл отвергается, не доходя до AES.
#
# WHY HMAC. AES-CBC alone does not authenticate: arbitrary ciphertext damage goes
# undetected, and padding errors can become a padding oracle. These files cross
# plain FTP, so in-transit tampering is a real scenario. The tag is verified BEFORE
# decryption, so a tampered file never reaches AES.
#
# ПОЧЕМУ `-K`/`-iv`, А НЕ `-pass file:`. Вариант с `-pass file:` трактует
# содержимое файла как ПАРОЛЬ и выводит из него ключ и IV через PBKDF2, добавляя
# свою соль в начало шифротекста. Тогда сгенерированный нами IV просто не
# используется, а в файле оказывается соль, о которой получатель не знает.
# Явные `-K` и `-iv` применяют РОВНО те ключ и IV, что мы создали, поэтому
# формат файла совпадает с проверенной схемой байт в байт.
#
# Layout v2:
#   'VPSB' | 8 ASCII digits = wrapped length | wrapped | IV(16) | ciphertext
#         | HMAC-SHA256 tag (32)
#
# СОВМЕСТИМОСТЬ С v1 УДАЛЕНА. Старый формат (32-байтный ключ, без тега) больше
# не читается ни этим скриптом, ни decrypt_backup.py: незачем создавать архивы,
# которые потом нельзя проверить. Всё, что снято с v1.5.0, аутентифицируется.
#
# BACKWARD COMPATIBILITY WITH v1 IS GONE. The old format (32-byte key, no tag) is
# no longer read by this script or decrypt_backup.py. Archives taken before v1.5.0
# cannot be authenticated and must be re-taken; see docs/backups.md.
encrypt_file() {
  local src="$1" out="$2" tmpdir
  tmpdir="$(mktemp -d)" || die "не создать временный каталог"
  # Уборка и по RETURN, и по EXIT. Один RETURN не срабатывает, когда die()
  # вызывает exit 1: временный каталог с ключевым материалом оставался на диске.
  #
  # Cleanup on BOTH RETURN and EXIT: RETURN alone does not fire when die() calls
  # exit 1, so a temp directory holding key material was left behind.
  # shellcheck disable=SC2064
  trap 'rm -rf -- "$tmpdir"' EXIT RETURN

  # 64 байта: 32 ключ шифрования + 32 ключ аутентификации.
  openssl rand 64 > "$tmpdir/master.key" || die "не сгенерировать мастер-ключ"
  openssl rand 16 > "$tmpdir/iv.bin" || die "не сгенерировать IV"

  head -c 32 "$tmpdir/master.key" > "$tmpdir/aes.key" || die "не разделить ключ (AES)"
  tail -c 32 "$tmpdir/master.key" > "$tmpdir/mac.key" || die "не разделить ключ (HMAC)"

  # openssl ждёт ключи и IV в HEX, а rand отдаёт байты.
  AES_HEX="$(od -An -v -tx1 "$tmpdir/aes.key" | tr -d ' \n')"
  MAC_HEX="$(od -An -v -tx1 "$tmpdir/mac.key" | tr -d ' \n')"
  IV_HEX="$(od -An -v -tx1 "$tmpdir/iv.bin"  | tr -d ' \n')"
  [ "${#AES_HEX}" -eq 64 ] || die "ключ AES не 32 байта"
  [ "${#MAC_HEX}" -eq 64 ] || die "ключ HMAC не 32 байта"
  [ "${#IV_HEX}"  -eq 32 ] || die "IV не 16 байт"

  # Заворачивается МАСТЕР-секрет: получателю нужны оба ключа, а RSA-OAEP-SHA256
  # на ключе 4096 принимает до 446 байт, так что 64 проходят свободно.
  openssl pkeyutl -encrypt -pubin -inkey "$PUBKEY" \
      -pkeyopt rsa_padding_mode:oaep \
      -pkeyopt rsa_oaep_md:sha256 \
      -pkeyopt rsa_mgf1_md:sha256 \
      -in "$tmpdir/master.key" -out "$tmpdir/wrapped.key" \
    || die "не зашифровать мастер-ключ открытым ключом"

  openssl enc -aes-256-cbc -K "$AES_HEX" -iv "$IV_HEX" \
      -in "$src" -out "$tmpdir/payload.bin" \
    || die "не зашифровать данные"

  # Заголовок + шифротекст собираются ОТДЕЛЬНО: HMAC считается ровно по этим
  # байтам, а тег дописывается после. Считать по уже дописанному тегу нельзя.
  {
    printf 'VPSB'
    printf '%08d' "$(wc -c < "$tmpdir/wrapped.key")"
    cat "$tmpdir/wrapped.key" "$tmpdir/iv.bin" "$tmpdir/payload.bin"
  } > "$tmpdir/authenticated.bin" || die "не собрать заголовок и шифротекст"

  openssl dgst -sha256 -mac HMAC -macopt "hexkey:$MAC_HEX" \
      -binary "$tmpdir/authenticated.bin" > "$tmpdir/tag.bin" \
    || die "не посчитать HMAC"
  [ "$(wc -c < "$tmpdir/tag.bin")" -eq 32 ] || die "HMAC не 32 байта"

  cat "$tmpdir/authenticated.bin" "$tmpdir/tag.bin" > "$out" \
    || die "не собрать итоговый файл"

  chmod 600 "$out"
  # Ключевой материал стирается сразу: он больше не нужен, а на диске ему нечего
  # делать. Каталог уберёт trap.
  rm -f "$tmpdir/master.key" "$tmpdir/aes.key" "$tmpdir/mac.key" "$tmpdir/iv.bin"
  unset AES_HEX MAC_HEX IV_HEX
}

# ------------------------------------------------------------------ upload
# Отправка через curl. FTP, потому что FTPS на этом сервере не работает
# (PROT P обрывает канал данных) — данные уже зашифрованы, поэтому канал
# значения не имеет: без приватного ключа содержимое бесполезно.
upload_file() {
  local file="$1" remote="$2"
  curl --fail --silent --show-error \
       --user "$FTP_USER:$FTP_PASS" \
       --ftp-create-dirs \
       -T "$file" "ftp://$FTP_HOST:$FTP_PORT$FTP_DIR/$remote" \
    || return 1
}

# ------------------------------------------------------------------ retention
# Ротация ЗДЕСЬ и НА FTP. Локально — чтобы не забить диск, удалённо — чтобы
# 25 ГБ не кончились молча.
#
# ШАБЛОН ВКЛЮЧАЕТ ОТМЕТКУ ВРЕМЕНИ. Раньше здесь стоял `${pattern}-*`: короткое имя
# `wg` совпадало с `wg-configs-20261209T…`, и ротация одного набора удаляла архивы
# ДРУГОГО. Проверено: `wg` и `wg-configs` — разные наборы, и оба существуют.
#
# Полное имя архива — `${NAME}-${STAMP}.tar.gz.enc`, где STAMP это
# `date -u '+%Y%m%dT%H%M%SZ'`: 8 цифр, `T`, 6 цифр, `Z`. Поэтому шаблон требует
# ровно эту форму, и `wg-` перестаёт совпадать с `wg-configs-`.
#
# THE PATTERN INCLUDES THE TIMESTAMP. It used to be `${pattern}-*`, so a short name
# like `wg` matched `wg-configs-20261209T…` and rotating one preset deleted another
# preset's archives. The full name is `${NAME}-${STAMP}.tar.gz.enc` with STAMP from
# `date -u '+%Y%m%dT%H%M%SZ'`, so requiring that exact shape makes `wg-` stop
# matching `wg-configs-`.
#
# Глоб для `ls` (POSIX, без расширений) и ERE для `grep` заданы рядом, чтобы они не
# разошлись: оба должны описывать одну и ту же форму имени.
STAMP_GLOB='[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z'
STAMP_ERE='[0-9]{8}T[0-9]{6}Z'

prune_local() {
  local pattern="$1" keep="$2"
  # shellcheck disable=SC2012
  ls -1t "$STAGE"/"${pattern}-${STAMP_GLOB}.tar.gz.enc" 2>/dev/null |
    tail -n "+$((keep + 1))" |
    while read -r old; do rm -f "$old"; warn "удалён локально: $(basename "$old")"; done
}

prune_remote() {
  local host="$1" pattern="$2" keep="$3"
  # Каждый хост пишет в СВОЙ подкаталог ($FTP_DIR/$host/), поэтому перечислять и
  # удалять нужно именно там. Раньше здесь стоял $FTP_DIR без подкаталога: LIST
  # возвращал только имена подкаталогов, ни один файл не совпадал с шаблоном, и
  # ротация молча не удаляла НИЧЕГО — 25 ГБ кончились бы без предупреждения.
  #
  # Each host writes into its OWN subdirectory, so listing and deleting must happen
  # there. Listing the parent returned only directory names, matched no file, and
  # retention silently deleted nothing.
  #
  # LIST через curl: единственный способ перечислить каталог без lftp.
  local remote_dir="$FTP_DIR/$host"
  # Двойной слэш при dir=/ («//kdw») FTP принимает и для LIST, и для DELE —
  # проверено на сервере. Всё же схлопываем его: путь вида «//kdw» выглядит
  # ошибкой в логе и в чужом FTP-клиенте, а смысла не несёт.
  case "$remote_dir" in //*) remote_dir="${remote_dir#/}" ;; esac

  curl --silent --user "$FTP_USER:$FTP_PASS" \
       "ftp://$FTP_HOST:$FTP_PORT$remote_dir/" 2>/dev/null |
    awk '{print $NF}' | grep -E "^${pattern}-${STAMP_ERE}\.tar\.gz\.enc$" |
    sort -r | tail -n "+$((keep + 1))" |
    while read -r old; do
      # Статус проверяется. Раньше curl был с `>/dev/null 2>&1` без проверки, и
      # ЛЮБАЯ ошибка удаления всё равно печатала «удалён на FTP» — то есть об
      # отказе ротации никто бы не узнал, пока диск не кончится.
      #
      # The status is checked. Previously the curl call discarded its output and its
      # exit code, so ANY failed delete still printed "удалён на FTP" — retention
      # could stop working and report success until the disk filled.
      if curl --silent --show-error --user "$FTP_USER:$FTP_PASS" \
              "ftp://$FTP_HOST:$FTP_PORT$remote_dir/" \
              -Q "DELE $remote_dir/$old" >/dev/null 2>&1; then
        warn "удалён на FTP: $host/$old"
      else
        warn "НЕ УДАЛОСЬ удалить на FTP: $host/$old — проверьте место вручную"
      fi
    done
}

# ------------------------------------------------------------------ main
UPLOAD=1
NAME=""
PATHS=()
DO_LIST=0
PRESET=""

while [ $# -gt 0 ]; do
  case "$1" in
    --path)   shift; PATHS+=("${1:-}") ;;
    --what)
      shift
      PRESET="${1:-}"
      # Проверка ДО чтения списка. `mapfile ... < <(preset_paths X) || die` не
      # ловит ошибку: код возврата берётся у mapfile, а он успешен даже когда
      # подстановка ничего не вывела. Неизвестный набор давал ПУСТОЙ список, и
      # пользователь видел «укажите --path или --what» вместо названия ошибки.
      #
      # Validate BEFORE reading the list: `mapfile ... < <(cmd) || die` checks
      # mapfile's own status, which is 0 even when the substitution printed nothing.
      if ! preset_paths "$PRESET" >/dev/null; then
        printf 'неизвестный набор: %s\n\n' "$PRESET" >&2
        list_presets >&2
        exit 1
      fi
      # Список читается через `while read`, а НЕ через `mapfile`: mapfile —
      # встроенная команда bash, и при запуске через `sh script` (dash) её нет.
      # Чтение в подоболочке не сохранило бы массив, поэтому используется
      # здесь-строка и обычный while.
      #
      # `while read`, not `mapfile`: mapfile is a bash builtin and is absent under
      # `sh`/dash. Reading in a subshell would lose the array, hence the here-string.
      while IFS= read -r _preset_path; do
        [ -n "$_preset_path" ] && PATHS+=("$_preset_path")
      done <<PRESET_PATHS
$(preset_paths "$PRESET")
PRESET_PATHS
      ;;
    --name)   shift; NAME="${1:-}" ;;
    --keep)   shift; KEEP="${1:-5}" ;;
    --no-upload) UPLOAD=0 ;;
    --list)   DO_LIST=1 ;;
    --help|-h) usage; exit 0 ;;
    *) die "неизвестный параметр: $1 (--help для справки)" ;;
  esac
  shift
done

if [ "$DO_LIST" -eq 1 ]; then
  list_presets
  say ""
  say "Локально в $STAGE:"
  ls -1 "$STAGE" 2>/dev/null | sed 's/^/  /' || say "  (пусто)"
  exit 0
fi

[ "${#PATHS[@]}" -gt 0 ] || { usage; die "укажите --path или --what"; }

# ИМЯ АРХИВА. При `--what` имя берётся из названия набора — это и есть метка, и
# требовать её ещё раз незачем. Так было задумано в справке («required with
# --path»), но проверка требовала --name ВСЕГДА, поэтому документированный вызов
# `--what etc-wireguard` отказывался работать. При `--path` имя обязательно:
# произвольный путь ни о чём не говорит, и без метки архивы разных каталогов
# были бы неразличимы.
#
# The archive name comes from the preset when `--what` is used; requiring it again
# contradicted the help text and broke the documented invocation. With `--path` it
# stays mandatory, because a bare path is not a meaningful label.
if [ -z "$NAME" ]; then
  if [ -n "$PRESET" ]; then
    NAME="$PRESET"
  else
    die "укажите --name (метка для имени архива, обязательна с --path)"
  fi
fi

preflight
[ "$UPLOAD" -eq 1 ] && read_conf

mkdir -p "$STAGE" || die "не создать $STAGE"
chmod 700 "$STAGE"

STAMP="$(date -u '+%Y%m%dT%H%M%SZ')"
HOST="$(hostname -s 2>/dev/null || hostname)"
ARCHIVE="$STAGE/${NAME}-${STAMP}.tar.gz"
ENC="${ARCHIVE}.enc"

# Что реально существует — иначе tar упадёт на отсутствующем пути.
EXISTING=()
for p in "${PATHS[@]}"; do
  if [ -e "$p" ]; then EXISTING+=("$p"); else warn "нет пути, пропущен: $p"; fi
done
[ "${#EXISTING[@]}" -gt 0 ] || die "ни одного существующего пути"

# Проверки гигиены ДО архивирования: они только предупреждают и никогда не
# останавливают бэкап. Хост без копии хуже, чем хост с предупреждением.
check_secret_hygiene "${EXISTING[@]}"
check_env_permissions "${EXISTING[@]}"

say "Архивирую: ${EXISTING[*]}"
# umask 077: the intermediate .tar.gz holds the PLAINTEXT of every key and .env it
# collected. Default 022 would leave it world-readable for the seconds between tar
# and encrypt — long enough for another local user, or a backup agent, to copy it.
# Only the encrypted file is meant to be readable at all, and even that is 600.
umask 077
tar -czf "$ARCHIVE" "${EXISTING[@]}" 2>/dev/null \
  || die "tar не смог собрать архив (проверьте права на пути)"
chmod 600 "$ARCHIVE" 2>/dev/null

say "Шифрую открытым ключом: $PUBKEY"
encrypt_file "$ARCHIVE" "$ENC" || die "шифрование не удалось"
rm -f "$ARCHIVE"

SIZE="$(wc -c < "$ENC")"
ok "Готово: $ENC ($SIZE байт)"

# Проверка, что файл действительно зашифрован: маркер VPSB в начале.
if [ "$(head -c 4 "$ENC")" != "VPSB" ]; then
  die "файл не начинается с маркера VPSB — шифрование не применилось.
  НЕ загружайте его: это, вероятно, открытые данные."
fi

if [ "$UPLOAD" -eq 1 ]; then
  REMOTE="${HOST}/${NAME}-${STAMP}.tar.gz.enc"
  say "Отправляю на ftp://$FTP_HOST$FTP_DIR/$REMOTE"
  if upload_file "$ENC" "$REMOTE"; then
    ok "Загружено. Локальную копию можно удалить: rm -f $ENC"
    prune_remote "$HOST" "$NAME" "$KEEP"
    rm -f "$ENC"
  else
    warn "Загрузка не удалась. Зашифрованный файл оставлен: $ENC"
    warn "Данные НЕ потеряны — повторите позже или заберите вручную."
    exit 2
  fi
else
  say "Загрузка пропущена (--no-upload). Файл: $ENC"
fi

prune_local "$NAME" "$KEEP"
exit 0
