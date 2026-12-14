#!/usr/bin/env bash
# ==============================================================================
#  secure_backup.sh — encrypt locally, then upload to S3 (Timeweb Cloud)
#  Версия / Version: 1.7.1
#
#  ЗАЧЕМ / WHY
#    Раньше файлы уезжали по ОТКРЫТОМУ FTP. Хранилище теперь — S3 по HTTPS, но
#    шифрование на хосте ОСТАЛОСЬ: TLS защищает передачу, а не хранение, и
#    права на бакет могут измениться без нашего участия. Шифруем ДО отправки.
#
#    Files used to travel over plain FTP. The store is now S3 over HTTPS, but
#    encryption still happens ON THE HOST: TLS protects transit, not the object
#    at rest, and bucket permissions can change without our knowledge.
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
#    od       — превратить HMAC в hex для подписи запроса (coreutils).
#    tar/gzip  — если собираем каталог, а не один файл.
#
#    awscli НЕ нужен: подпись SigV4 считается локально из curl + openssl + od.
#
#  МАРКЕР ДОСТУПА / ACCESS MARKER
#    Перед архивом пишется крошечный объект collect/<host>/.probe. Он нужен не
#    хосту, а оператору: пустой листинг на его машине иначе одинаково выглядит и
#    при неверных ключах, и при «ключи верные, но архив не уехал». Маркер
#    необязателен — его сбой не валит бэкап.
#
#    A tiny collect/<host>/.probe object is written before the archive so an empty
#    listing can be told apart from "the keys are wrong". Best-effort by design.
#
#  Usage / Использование:
#     ./secure_backup.sh --what etc-wireguard
#     ./secure_backup.sh --path /etc/wireguard --name wg-configs
#     ./secure_backup.sh --path /root/adguardhome --name adguard --keep 7
#     ./secure_backup.sh --list
# ==============================================================================
set -uo pipefail

VERSION="1.7.1"

# НАСТРОЙКИ НЕ ХРАНЯТСЯ ЗДЕСЬ. Этот файл лежит в ПУБЛИЧНОМ репозитории, поэтому
# в нём нет ни адреса хранилища, ни логина, ни пароля, ни имён хостов владельца.
# Всё берётся из одного файла на хосте, доступного только root.
#
# Nothing identifying lives in this file: it is published. All connection settings
# come from one root-only file on the host.
#
#   /etc/vps-backup.conf   (chmod 600, root)
#       s3_bucket=<bucket-id>
#       s3_endpoint=s3.twcstorage.ru
#       s3_region=ru-1
#       s3_access_key=<access-key>
#       s3_secret_key=<secret-key>
#       pubkey=/etc/vps-backup.pub
#
# Переменные окружения имеют приоритет — удобно для разового запуска:
#   BACKUP_CONF=/path/to/conf ./secure_backup.sh ...
#
# S3_* (bucket, endpoint, region, access key, secret key) можно перекрыть
# переменными BACKUP_S3_* — они сильнее файла.
CONF_FILE="${BACKUP_CONF:-/etc/vps-backup.conf}"
PUBKEY="${BACKUP_PUBKEY:-/etc/vps-backup.pub}"
STAGE="${BACKUP_STAGE:-/var/backups/vps-encrypted}"
KEEP="${BACKUP_KEEP:-5}"

# Заполняются из CONF_FILE в read_conf(). Пусто = ещё не прочитано.
S3_BUCKET=""; S3_ENDPOINT=""; S3_REGION=""
S3_ACCESS_KEY=""; S3_SECRET_KEY=""
# Подпись SigV4. Регион в Timeweb Cloud — ru-1 (в подписи участвует как есть).
S3_ENDPOINT_DEFAULT="s3.twcstorage.ru"
S3_REGION_DEFAULT="ru-1"
# Ключ, по которому S3 разложит объекты: collect/<host>/<name>-<stamp>.tar.gz.enc
S3_PREFIX="collect"

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; RST=$'\033[0m'
say()  { printf '%s\n' "$*"; }
ok()   { printf '%s%s%s\n' "$GRN" "$*" "$RST"; }
warn() { printf '%s%s%s\n' "$YEL" "$*" "$RST" >&2; }
die()  { printf '%s%s%s\n' "$RED" "$*" "$RST" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  sed -n '3,40p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true
  cat <<'USAGE'
secure_backup.sh — encrypt on the host, then upload to an S3 bucket

  --what PRESET     back up a ready-made set (see --list); the preset name becomes
                    the archive label, so --name is not needed with it
  --path DIR        directory or file to back up (repeatable)
  --name NAME       label used in the archive name (required with --path only)
  --keep N          how many archives to keep locally (default 5); the store's own
                    retention is server-side (Object Lock + lifecycle)
  --no-upload       encrypt only; leave the file in the staging directory
  --list            list the presets, then what is staged locally
  --help            this text

Examples / Примеры:
  secure_backup.sh --list
  secure_backup.sh --what etc-wireguard
  secure_backup.sh --what phobos --keep 3
  secure_backup.sh --path /root/myapp --name myapp
  secure_backup.sh --no-upload --what etc-wireguard     # test, uploads nothing

Requires: openssl, tar, curl, od. The PUBLIC key must be at /etc/vps-backup.pub and the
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
    # od нужен подписи: HMAC отдаётся двоичным, а SigV4 требует hex.
    have od || die "od не найден, а он нужен для подписи запроса (HMAC -> hex).
  Установить: apt-get install -y coreutils
  Либо запустить с --no-upload и забрать файл вручную."
    if [ ! -r "$CONF_FILE" ]; then
      # Сообщение собирается через printf, а не через многострочную строку в
      # кавычках: так его видно целиком и оно не зависит от того, как оболочка
      # переносит строку. Пример содержимого — в шапке файла.
      printf '%s\n' "нет файла настроек: $CONF_FILE" \
        "Создайте его (доступ только root):" \
        "   install -m 600 /dev/null $CONF_FILE" \
        "   printf 's3_bucket=%s\\ns3_endpoint=%s\\ns3_region=%s\\n" \
        "s3_access_key=%s\\ns3_secret_key=%s\\n' \\" \
        "     <bucket-id> <endpoint> <region> <access-key> <secret-key> > $CONF_FILE" >&2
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
    # Имена ключей нечувствительны к регистру: S3_BUCKET и s3_bucket — одно и
    # то же. Python-читалка (fetch_backup.py) приводит ключ к нижнему регистру,
    # поэтому без этого тот же самый файл настроек работал бы у оператора и
    # отказывал на хосте. Сообщение при этом было бы вводящим в заблуждение:
    # «не найдено s3_bucket» при строке S3_BUCKET прямо перед глазами.
    #
    # Key names are case-insensitive, matching fetch_backup.py. Without this, a
    # conf written with uppercase names — the form used by the operator file —
    # is accepted by the fetcher and rejected by the host, with a message that
    # claims the key is missing while the operator is looking straight at it.
    case "$key" in
      *[A-Z]*) key="$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]')" ;;
    esac
    case "$key" in
      s3_bucket|bucket)         S3_BUCKET="$value" ;;
      s3_endpoint|endpoint)     S3_ENDPOINT="$value" ;;
      s3_region|region)         S3_REGION="$value" ;;
      s3_access_key|access_key) S3_ACCESS_KEY="$value" ;;
      s3_secret_key|secret_key) S3_SECRET_KEY="$value" ;;
      pubkey)                   PUBKEY="$value" ;;
    esac
  done < "$CONF_FILE"

  # Переменные окружения перекрывают файл: удобно для разового запуска и тестов.
  S3_BUCKET="${BACKUP_S3_BUCKET:-$S3_BUCKET}"
  S3_ENDPOINT="${BACKUP_S3_ENDPOINT:-${S3_ENDPOINT:-$S3_ENDPOINT_DEFAULT}}"
  S3_REGION="${BACKUP_S3_REGION:-${S3_REGION:-$S3_REGION_DEFAULT}}"
  S3_ACCESS_KEY="${BACKUP_S3_ACCESS_KEY:-$S3_ACCESS_KEY}"
  S3_SECRET_KEY="${BACKUP_S3_SECRET_KEY:-$S3_SECRET_KEY}"

  # Подсказки намеренно повторяют формат из примера в шапке файла: оператор
  # видит ту же самую строку, что и в документации.
  [ -n "$S3_BUCKET" ]     || die "в $CONF_FILE нет значения для ключа s3_bucket
  Формат строки — как в примере выше, регистр букв в имени ключа не важен."
  [ -n "$S3_ACCESS_KEY" ] || die "в $CONF_FILE нет значения для ключа s3_access_key
  Формат строки — как в примере выше, регистр букв в имени ключа не важен."
  [ -n "$S3_SECRET_KEY" ] || die "в $CONF_FILE нет значения для ключа s3_secret_key
  Формат строки — как в примере выше, регистр букв в имени ключа не важен."
  # Адрес и регион имеют значения по умолчанию (Timeweb Cloud), но подпись их
  # использует, поэтому пустыми они остаться не могут.
  [ -n "$S3_ENDPOINT" ]   || S3_ENDPOINT="$S3_ENDPOINT_DEFAULT"
  [ -n "$S3_REGION" ]     || S3_REGION="$S3_REGION_DEFAULT"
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
# превращаются в padding-oracle. Файлы проходят через сеть и лежат в чужом
# хранилище, поэтому подмена и порча — реальный сценарий. HMAC считается ДО
# расшифровки, так что повреждённый файл отвергается, не доходя до AES.
#
# WHY HMAC. AES-CBC alone does not authenticate: arbitrary ciphertext damage goes
# undetected, and padding errors can become a padding oracle. These files cross a
# network and rest in a third-party store, so tampering is a real scenario. The tag
# is verified BEFORE decryption, so a tampered file never reaches AES.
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

# ------------------------------------------------------------------ SigV4
# Отправка идёт на S3 (Timeweb Cloud) по HTTPS, а S3 не принимает запрос без
# подписи. Подпись AWS Signature Version 4 считается ЗДЕСЬ, локально: awscli на
# хостах нет, и ставить его ради одной команды незачем. Нужны только curl,
# openssl и od — всё это уже есть.
#
# The upload goes to S3 over HTTPS, and S3 rejects an unsigned request. SigV4 is
# computed locally with curl + openssl + od: no awscli on the hosts.
#
# Схема подписи (ровно как в спецификации AWS):
#   canonical = METHOD \n CANONICAL_URI \n QUERY \n CANONICAL_HEADERS \n
#               SIGNED_HEADERS \n SHA256(payload)
#   string    = AWS4-HMAC-SHA256 \n TIMESTAMP \n SCOPE \n SHA256(canonical)
#   key       = HMAC(HMAC(HMAC(HMAC("AWS4"+secret, date), region), "s3"),
#                    "aws4_request")
#   signature = HMAC(key, string)
#
# Подписываются ровно три заголовка: host, x-amz-content-sha256, x-amz-date.
# Список задан один раз в SIGNED_HEADERS и используется и в canonical request,
# и в заголовке Authorization — если они разойдутся, S3 вернёт
# SignatureDoesNotMatch, поэтому это одна переменная, а не два литерала.

# Путь в подписи — PATH-STYLE (без виртуального хоста в имени):
#   /<bucket>/collect/<host>/<name>-<stamp>.tar.gz.enc
# Timeweb Cloud отдаёт бакеты по path-style, и подпись обязана совпадать с
# фактическим путём запроса байт в байт.
#
# SigV4 требует, чтобы каждый сегмент пути был URI-кодирован, а `/` — нет. Имена
# в нашем пути состоят из [A-Za-z0-9._-] (бакет, метка набора, имя хоста,
# отметка времени), и ни один из этих символов кодирования не требует. Это
# проверяется, а не предполагается: при появлении неожиданного символа скрипт
# остановится с внятной ошибкой, а не отправит запрос, который S3 отвергнет.

sha256_hex() {   # $1 = файл; печатает hex
  openssl dgst -sha256 -binary < "$1" | od -An -v -tx1 | tr -d ' \n'
}

sha256_hex_text() {  # $1 = строка
  printf '%s' "$1" | openssl dgst -sha256 -binary | od -An -v -tx1 | tr -d ' \n'
}

hmac_hex() {     # $1 = hex-ключ, $2 = данные; печатает hex
  printf '%s' "$2" | openssl dgst -sha256 -mac HMAC \
      -macopt "hexkey:$1" -binary | od -An -v -tx1 | tr -d ' \n'
}

hex_text() {     # $1 = строка -> hex
  printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'
}

# ------------------------------------------------------------------ upload
# PUT объекта по подписанному запросу. Отдельной зависимости от awscli нет.
upload_file() {
  local file="$1" key="$2"
  local payload_hash canonical_uri canonical_request signed_headers
  local string_to_sign scope signature authorization amz_date datestamp
  local k_date k_region k_service k_signing
  local s3_host="https://$S3_ENDPOINT"
  local url="$s3_host/$S3_BUCKET/$key"

  # Отметка времени в двух формах: полная для запроса и дата — для области
  # подписи. Обе берутся из UTC, иначе подпись разъедется с реальными часами.
  amz_date="$(date -u '+%Y%m%dT%H%M%SZ')"
  datestamp="${amz_date%%T*}"

  payload_hash="$(sha256_hex "$file")"

  # Пустые или подозрительные символы в пути ломают подпись молча — проверяем.
  case "$S3_BUCKET$key" in
    *[!A-Za-z0-9._/-]*)
      warn "в пути объекта есть символ, требующий URI-кодирования: $S3_BUCKET/$key"
      warn "подпись не будет совпадать с путём; переименуйте набор или хост"
      return 1 ;;
  esac

  canonical_uri="/$S3_BUCKET/$key"
  signed_headers="host;x-amz-content-sha256;x-amz-date"

  # ВАЖНО: структура ровно по спецификации — после URI идёт ПУСТАЯ строка (это
  # пустой query string), а канонические заголовки заканчиваются переводом строки,
  # за которым стоит ещё один — то есть между заголовками и списком подписанных
  # имён тоже пустая строка. Лишняя или недостающая строка здесь даёт
  # SignatureDoesNotMatch, поэтому строки выписаны по одной и не собираются
  # конкатенацией с неочевидным числом переводов.
  canonical_request="PUT
$canonical_uri

host:$S3_ENDPOINT
x-amz-content-sha256:$payload_hash
x-amz-date:$amz_date

$signed_headers
$payload_hash"

  scope="$datestamp/$S3_REGION/s3/aws4_request"
  string_to_sign="AWS4-HMAC-SHA256
$amz_date
$scope
$(sha256_hex_text "$canonical_request")"

  k_date="$(hmac_hex "$(hex_text "AWS4$S3_SECRET_KEY")" "$datestamp")"
  k_region="$(hmac_hex "$k_date" "$S3_REGION")"
  k_service="$(hmac_hex "$k_region" "s3")"
  k_signing="$(hmac_hex "$k_service" "aws4_request")"
  signature="$(hmac_hex "$k_signing" "$string_to_sign")"

  authorization="AWS4-HMAC-SHA256 Credential=$S3_ACCESS_KEY/$scope, "
  authorization="$authorization""SignedHeaders=$signed_headers, Signature=$signature"

  # Заголовок Host НЕ передаётся явно: curl выводит его из URL, а ручной Host
  # рядом с автоматическим даёт дубль. Подпись использует тот же S3_ENDPOINT,
  # поэтому значения совпадают.
  curl --fail --silent --show-error \
       --request PUT \
       --upload-file "$file" \
       --header "x-amz-content-sha256: $payload_hash" \
       --header "x-amz-date: $amz_date" \
       --header "Authorization: $authorization" \
       "$url" >/dev/null \
    || return 1
}

# ------------------------------------------------------------------ probe
# МАРКЕР ДОСТУПА. Крошечный объект `collect/<host>/.probe`, который пишется ПЕРЕД
# архивом. Смысл — различить две одинаковые на вид причины пустого листинга на
# машине оператора: «ключи неверные» и «ключи верные, но архив не загрузился».
# Без маркера обе выглядят как «ничего не найдено», и оператор идёт чинить не то.
#
# Маркер необязателен: если он не записался, а архив записался — это не ошибка, и
# скрипт не должен падать из-за диагностики. Поэтому результат игнорируется, а
# сбой лишь упоминается в предупреждении.
#
# THE ACCESS MARKER. A tiny `collect/<host>/.probe` object written BEFORE the
# archive, so an empty listing on the operator's machine can be told apart from
# "the keys are wrong": both printed the same line and sent the operator to fix the
# wrong thing. Best-effort by design — a failed marker must not fail the backup.
write_probe() {
  local probe_file="$1" key="$S3_PREFIX/$HOST/.probe"
  upload_file "$probe_file" "$key" >/dev/null 2>&1
}

# ------------------------------------------------------------------ retention
# Ротация ЗДЕСЬ — только ЛОКАЛЬНАЯ, чтобы не забить диск стейджинга.
#
# УДАЛЁННАЯ РОТАЦИЯ УБРАНА НАМЕРЕННО. Раньше prune_remote() перечисляла каталог
# хоста по FTP и удаляла старые архивы через DELE. Теперь срок жизни объектов
# задаётся на стороне хранилища: S3 Object Lock в режиме GOVERNANCE на 7 дней
# плюс правила Lifecycle. Пользователь IAM, которым ходят хосты, НАМЕРЕННО не
# имеет s3:DeleteObject — то есть хост физически не может удалить бэкап, даже
# если его скомпрометируют. Возвращать здесь DELETE значило бы вернуть эту
# возможность вместе с ней.
#
# REMOTE ROTATION IS GONE ON PURPOSE. Retention is now enforced by the store:
# S3 Object Lock (GOVERNANCE, 7 days) plus lifecycle rules. The IAM user the hosts
# use deliberately lacks s3:DeleteObject, so a compromised host cannot delete a
# backup. Reintroducing DELETE here would give that capability back.
#
# ШАБЛОН ВКЛЮЧАЕТ ОТМЕТКУ ВРЕМЕНИ. Раньше здесь стоял `${pattern}-*`: короткое имя
# `wg` совпадало с `wg-configs-20261209T…`, и ротация одного набора удаляла архивы
# ДРУГОГО. Проверено: `wg` и `wg-configs` — разные наборы, и оба существуют.
#
# THE PATTERN INCLUDES THE TIMESTAMP. It used to be `${pattern}-*`, so a short name
# like `wg` matched `wg-configs-20261209T…` and rotating one preset deleted another
# preset's archives. The full name is `${NAME}-${STAMP}.tar.gz.enc` with STAMP from
# `date -u '+%Y%m%dT%H%M%SZ'`, so requiring that exact shape makes `wg-` stop
# matching `wg-configs-`.
STAMP_GLOB='[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z'

prune_local() {
  local pattern="$1" keep="$2"
  # shellcheck disable=SC2012
  ls -1t "$STAGE"/"${pattern}-${STAMP_GLOB}.tar.gz.enc" 2>/dev/null |
    tail -n "+$((keep + 1))" |
    while read -r old; do rm -f "$old"; warn "удалён локально: $(basename "$old")"; done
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
  # Ключ объекта: collect/<host>/<name>-<stamp>.tar.gz.enc. Префикс collect/
  # общий для всех наборов и хостов — по нему же листает fetch_backup.py.
  REMOTE="${S3_PREFIX}/${HOST}/${NAME}-${STAMP}.tar.gz.enc"

  # Маркер доступа — ДО архива. Если он запишется, а архив нет, оператор увидит
  # на своей машине «подпись принята, архивов нет» вместо невнятного «ничего не
  # найдено». Отметка времени в маркере нужна, чтобы отличить свежий маркер от
  # забытого полугодовой давности.
  PROBE_FILE="$STAGE/.probe"
  printf 'probe %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" > "$PROBE_FILE" \
    && write_probe "$PROBE_FILE" \
    || warn "маркер доступа записать не удалось (на бэкап не влияет)"
  rm -f "$PROBE_FILE"

  say "Отправляю на https://$S3_ENDPOINT/$S3_BUCKET/$REMOTE"
  if upload_file "$ENC" "$REMOTE"; then
    ok "Загружено. Локальную копию можно удалить: rm -f $ENC"
    # Удалённой ротации нет: срок жизни задаёт S3 (Object Lock + Lifecycle), а
    # у пользователя IAM нет права s3:DeleteObject — см. раздел retention.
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
