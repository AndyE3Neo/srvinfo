#!/usr/bin/env python3
"""fetch_backup.py — забрать бэкапы из S3 и расшифровать их.

ЗАЧЕМ / WHY
    secure_backup.sh умеет только ОТПРАВЛЯТЬ. Обратной половины не было: чтобы
    получить файл, приходилось вручную собирать запрос. Скрипт перечисляет
    хранилище, скачивает нужное и, если файл зашифрован, расшифровывает его
    приватным ключом.

    secure_backup.sh only UPLOADS. This is the other half: list the store, fetch
    what you need, and decrypt it with the private key.

    Хранилище — S3 по HTTPS (Timeweb Cloud, region ru-1), адресация path-style.
    Подпись — AWS Signature Version 4. Только стандартная библиотека: boto3 не
    нужен, поэтому скрипт работает на любой машине без установки пакетов. Один
    путь исполнения вместо двух — нечему расходиться.

    The store is S3 over HTTPS, path-style addressing, signed with AWS Signature
    Version 4. Standard library only: no boto3, one code path.

ГДЕ ЗАПУСКАТЬ / WHERE
    Только на машине оператора: здесь лежит приватный ключ. На хостах его нет,
    поэтому хосты не могут расшифровать ни своих, ни чужих бэкапов.

Использование / Usage:
    python tools/fetch_backup.py --list
    python tools/fetch_backup.py --list --host-dir HOST
    python tools/fetch_backup.py --host-dir HOST
    python tools/fetch_backup.py --host-dir HOST --name etc-wireguard
    python tools/fetch_backup.py --name collect --list-contents
    python tools/fetch_backup.py --get /HOST/etc-wireguard-20261204T132717Z.tar.gz.enc

    HOST — каталог хоста внутри хранилища (имя машины). Примеры намеренно
    безобидны: файл публикуется, поэтому настоящих имён хостов здесь нет.
    HOST is the host directory inside the store. The examples are deliberately
    generic: this file is published, so no real host names appear in it.

НАСТРОЙКА / CONFIGURATION
    Ключи берутся из ~/.vps-backup.conf (или /etc/vps-backup.conf для серверной
    половины), переменные окружения сильнее файла:

        bucket=<bucket-id>          или BACKUP_S3_BUCKET
        endpoint=s3.twcstorage.ru   или BACKUP_S3_ENDPOINT
        region=ru-1                 или BACKUP_S3_REGION
        access_key=<access-key>     или BACKUP_S3_ACCESS_KEY
        secret_key=<secret-key>     или BACKUP_S3_SECRET_KEY

    Ничего из этого не зашито в файл: он публикуется.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import io
import os
import re
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

DEFAULT_ENDPOINT = "s3.twcstorage.ru"
DEFAULT_REGION = "ru-1"
# Префикс, под которым secure_backup.sh кладёт объекты: collect/<host>/<файл>.
# Он же срезается при показе, чтобы --host-dir HOST совпадал с прежним видом
# путей (раньше это был каталог хоста на FTP).
PREFIX = "collect"

DEFAULT_OUT = os.path.join(PROJECT, "backup-downloads")
PRIVATE_KEY = os.path.join(PROJECT, "backup-keys", "backup-private.pem")
ARCHIVE_RE = re.compile(r"^(.+)-(\d{8}T\d{6}Z)\.tar\.gz\.enc$")

# Подпись пустого тела. Для всех запросов чтения тело пустое, и это значение —
# часть подписи, а не деталь реализации.
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
TIMEOUT = 300
ALGORITHM = "AWS4-HMAC-SHA256"
SIGNED_HEADERS = "host;x-amz-content-sha256;x-amz-date"


# --------------------------------------------------------------------- ошибки
class S3Error(Exception):
    """Запрос отвергнут хранилищем. Хранит код и тело ответа."""

    def __init__(self, status: int, body: str, url: str = ""):
        self.status = status
        self.body = body
        self.url = url
        self.code = _xml_field(body, "Code")
        self.message = _xml_field(body, "Message")
        # Ошибка транспорта (нет DNS, отказ в соединении, таймаут) приходит без
        # XML: `code` и `message` пусты, и `HTTP 0` ничего не объясняет. В этом
        # случае причиной служит само тело — оно и попадает в текст.
        #
        # A transport failure (DNS, refused, timeout) arrives with no XML, so `code`
        # and `message` are empty and `HTTP 0` explains nothing. Fall back to the
        # body, which IS the reason in that case.
        if self.code or self.message:
            detail = f"HTTP {status} {self.code or ''} {self.message or ''}".strip()
        else:
            detail = (body or "").strip() or f"HTTP {status}"
        super().__init__(detail)

    def hint(self) -> str:
        """Понятная причина и что именно поправить.

        WHY: `SignatureDoesNotMatch` — не диагноз, а симптом. Без подсказки
        оператор идёт менять ключи наугад и может сломать рабочий доступ.
        """
        code = self.code or ""
        if code == "SignatureDoesNotMatch":
            return ("Не совпала подпись. Проверьте secret_key (частая причина — "
                    "лишний пробел или обрезанный хвост) и region=ru-1. "
                    "Подпись живёт 15 минут: отстающие часы машины дают тот же код.")
        if code == "AccessDenied":
            return ("Ключу не разрешены s3:ListBucket и s3:GetObject. "
                    "Права выдаются в консоли хранилища; удаление намеренно не "
                    "выдаётся — срок жизни объектов задаёт lifecycle.")
        if code == "NoSuchBucket":
            return ("Бакета с таким именем нет. Проверьте bucket= — это "
                    "идентификатор бакета, а не его отображаемое имя.")
        if code in ("AuthorizationHeaderMalformed", "PermanentRedirect"):
            return (f"Похоже, регион не тот. В ответе указан ожидаемый регион; "
                    f"сейчас задан region={self.message or '?'}.")
        if code in ("InvalidAccessKeyId",):
            return "Такого access_key нет. Проверьте, что скопирован ключ, а не его имя."
        if code == "RequestTimeTooSkewed":
            return "Часы машины сильно отстают или убежали. Подпись привязана к UTC."
        return ""


def _xml_field(body: str, tag: str) -> str:
    """Достать значение тега из XML-ошибки S3, не падая на неожиданном ответе.

    Регулярка, а не ElementTree: тело ошибки приходит и от прокси, и от
    балансировщика, то есть может быть HTML. Парсер упал бы, а нам нужен код.
    """
    match = re.search(rf"<{tag}>(.*?)</{tag}>", body or "", re.S)
    return match.group(1).strip() if match else ""


# ------------------------------------------------------------------ настройки
def read_conf() -> dict:
    """Прочитать ~/.vps-backup.conf, если он есть. Переменные окружения сильнее."""
    conf = {}
    path = os.path.expanduser("~/.vps-backup.conf")
    if os.path.isfile(path):
        with io.open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                conf[key.strip().lower()] = value.strip()
    return conf


def resolve(conf: dict) -> dict:
    """Собрать действующие настройки: окружение сильнее конфига, конфиг — умолчаний."""

    def get(env_name, conf_keys, default=""):
        value = (os.environ.get(env_name) or "").strip()
        if value:
            return value
        for name in conf_keys:
            value = (conf.get(name) or "").strip()
            if value:
                return value
        return default

    return {
        "bucket": get("BACKUP_S3_BUCKET", ("s3_bucket", "bucket")),
        "endpoint": get("BACKUP_S3_ENDPOINT", ("s3_endpoint", "endpoint"), DEFAULT_ENDPOINT),
        "region": get("BACKUP_S3_REGION", ("s3_region", "region"), DEFAULT_REGION),
        "access_key": get("BACKUP_S3_ACCESS_KEY", ("s3_access_key", "access_key")),
        "secret_key": get("BACKUP_S3_SECRET_KEY", ("s3_secret_key", "secret_key")),
    }


def require(settings: dict) -> None:
    """Отказать с точным шаблоном, если ключей нет. Молча ходить в сеть нельзя."""
    missing = [name for name in ("bucket", "access_key", "secret_key")
               if not settings.get(name)]
    if not missing:
        return
    sys.exit(
        "нет доступа к хранилищу: не задано " + ", ".join(missing) + ".\n"
        "  Задайте переменные окружения BACKUP_S3_BUCKET, BACKUP_S3_ACCESS_KEY,\n"
        "  BACKUP_S3_SECRET_KEY или добавьте в ~/.vps-backup.conf строки:\n"
        "\n"
        "      bucket=<bucket-id>\n"
        "      endpoint=s3.twcstorage.ru\n"
        "      region=ru-1\n"
        "      access_key=<access-key>\n"
        "      secret_key=<secret-key>\n"
        "\n"
        "  Значения намеренно не зашиты в скрипт: он публикуется.")


# -------------------------------------------------------------------- подпись
def _uri(value: str) -> str:
    """URI-кодирование одного сегмента по требованиям SigV4.

    Отличие от urllib.parse.quote по умолчанию: `~` не кодируется, а `/` — да.
    AWS требует кодировать ВСЁ, кроме unreserved-символов A-Za-z0-9-._~.
    """
    return urllib.parse.quote(value, safe="-_.~")


def _canonical_uri(bucket: str, key: str = "") -> str:
    """Путь в path-style виде: /<bucket>/<key>, каждый сегмент закодирован.

    path-style, а не virtual-host: так хранилище отдаёт бакеты, и подпись
    обязана совпадать с фактическим путём запроса байт в байт.
    """
    path = "/" + _uri(bucket)
    if key:
        path += "/" + "/".join(_uri(part) for part in key.split("/"))
    return path


def _canonical_query(params) -> str:
    """Каноническая строка запроса: параметры отсортированы и закодированы."""
    encoded = sorted((_uri(name), _uri(value)) for name, value in params)
    return "&".join(f"{name}={value}" for name, value in encoded)


def sign(secret: str, region: str, method: str, host: str, path: str,
         query: str, amz_date: str) -> str:
    """Посчитать подпись SigV4. Отдельная функция — её проверяют тесты."""
    datestamp = amz_date[:8]
    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{EMPTY_SHA256}\n"
        f"x-amz-date:{amz_date}\n")
    # Пустая строка между URI и query — это пустой query string, а не форматирование.
    canonical_request = (
        f"{method}\n{path}\n{query}\n{canonical_headers}\n"
        f"{SIGNED_HEADERS}\n{EMPTY_SHA256}")
    scope = f"{datestamp}/{region}/s3/aws4_request"
    string_to_sign = (
        f"{ALGORITHM}\n{amz_date}\n{scope}\n"
        + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest())

    key = ("AWS4" + secret).encode("utf-8")
    for part in (datestamp, region, "s3", "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()


def scope_of(region: str, amz_date: str) -> str:
    return f"{amz_date[:8]}/{region}/s3/aws4_request"


# -------------------------------------------------------------------- клиент
class Store:
    """Минимальный клиент S3: перечислить и скачать. Больше ничего не нужно."""

    def __init__(self, settings: dict):
        self.bucket = settings["bucket"]
        self.region = settings["region"]
        self.access_key = settings["access_key"]
        self.secret_key = settings["secret_key"]
        raw = (settings.get("endpoint") or DEFAULT_ENDPOINT).strip()
        if "://" not in raw:
            raw = "https://" + raw
        parts = urllib.parse.urlsplit(raw)
        # netloc, а не hostname: он сохраняет порт, если он указан, а заголовок
        # Host обязан совпадать с подписанным — вместе с портом.
        self.scheme = parts.scheme or "https"
        self.host = parts.netloc
        if not self.host:
            raise ValueError(f"не разобрать адрес хранилища: {settings.get('endpoint')!r}")

    # -- низкий уровень ----------------------------------------------------
    def _request(self, method: str, key: str = "", params=()) -> bytes:
        amz_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = _canonical_uri(self.bucket, key)
        query = _canonical_query(params)
        signature = sign(self.secret_key, self.region, method, self.host,
                         path, query, amz_date)
        authorization = (
            f"{ALGORITHM} Credential={self.access_key}/{scope_of(self.region, amz_date)}, "
            f"SignedHeaders={SIGNED_HEADERS}, Signature={signature}")
        url = f"{self.scheme}://{self.host}{path}" + (f"?{query}" if query else "")
        request = urllib.request.Request(url, method=method, headers={
            "Host": self.host,
            "x-amz-content-sha256": EMPTY_SHA256,
            "x-amz-date": amz_date,
            "Authorization": authorization,
        })
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            raise S3Error(exc.code, body, url) from None
        except urllib.error.URLError as exc:
            raise S3Error(0, f"{exc.reason}", url) from None

    # -- операции ----------------------------------------------------------
    def list_objects(self, prefix: str = PREFIX + "/") -> list:
        """Перечислить объекты. -> [(key, size)]

        Пагинация обязательна: S3 отдаёт максимум 1000 ключей за ответ и
        помечает остаток через IsTruncated. Без цикла бэкапы после тысячного
        объекта просто исчезали бы из вывода — молча.
        """
        entries, token = [], None
        while True:
            params = [("list-type", "2"), ("prefix", prefix), ("max-keys", "1000")]
            if token:
                params.append(("continuation-token", token))
            root = ET.fromstring(self._request("GET", "", params))
            _strip_namespaces(root)
            for item in root.findall("Contents"):
                key = (item.findtext("Key") or "")
                if not key:
                    continue
                try:
                    size = int(item.findtext("Size") or 0)
                except ValueError:
                    size = 0
                entries.append((key, size))
            truncated = (root.findtext("IsTruncated") or "false").lower() == "true"
            token = root.findtext("NextContinuationToken")
            if not truncated or not token:
                return entries

    def get(self, key: str) -> bytes:
        return self._request("GET", key)


def _strip_namespaces(root) -> None:
    """Убрать `{ns}` из тегов, чтобы findall("Contents") работал.

    Пространство имён в ответе S3 задано, и без снятия теги выглядят как
    `{http://s3.amazonaws.com/doc/2006-03-01/}Contents` — поиск по короткому
    имени не находил бы ничего, и список всегда был бы пустым.
    """
    for element in root.iter():
        if isinstance(element.tag, str) and element.tag.startswith("{"):
            element.tag = element.tag.split("}", 1)[1]


def _explain_empty(every: list, service: list, args) -> None:
    """Объяснить пустой результат. «Ничего не найдено» одинаково выглядит и при
    неверных ключах, и при пустом бакете, и при фильтре, отсеявшем всё, — а это
    три разные причины с тремя разными действиями."""
    if not every:
        print("  Хранилище доступно и подпись принята — бакет пуст.")
        print("  Запустите secure_backup.sh на хосте, чтобы загрузить первый архив.")
        return

    if service and not any(not os.path.basename(k).startswith(".") for k, _ in every):
        hosts = sorted({k.split("/")[1] for k in
                        (key for key, _ in service) if k.count("/") >= 2})
        print("  Подпись принята: хранилище отвечает, ключи верные.")
        print(f"  Служебные объекты есть у {len(hosts)} хост(ов): "
              + ", ".join(hosts))
        print("  Архивов нет ни у одного. Значит, хост дошёл до хранилища и")
        print("  записал маркер, но загрузка архива не состоялась — смотрите")
        print("  вывод secure_backup.sh на самом хосте (код возврата 2).")
        if getattr(args, "host_dir", None) or getattr(args, "name", None):
            print("  Фильтр здесь ни при чём: подходящих объектов нет вовсе.")
        return

    print(f"  В хранилище {len(every)} объект(ов), но ни один не подошёл под фильтр.")
    if getattr(args, "host_dir", None):
        print(f"  --host-dir {args.host_dir}: каталога с таким именем нет.")
    if getattr(args, "name", None):
        print(f"  --name {args.name}: метки с таким именем нет.")
    print("  Без фильтров покажет всё: python fetch_backup.py --list")


# ------------------------------------------------------------------ вывод
def display(key: str) -> str:
    """Ключ в прежнем виде пути: без префикса collect/ и с ведущим слэшем."""
    if key.startswith(PREFIX + "/"):
        key = key[len(PREFIX) + 1:]
    return "/" + key.lstrip("/")


def normalize_key(value: str) -> str:
    """Принять путь в любом из видов: /HOST/f, HOST/f, collect/HOST/f."""
    key = (value or "").strip().lstrip("/")
    if not key.startswith(PREFIX + "/"):
        key = f"{PREFIX}/{key}"
    return key


def human(n: int) -> str:
    for unit in ("b", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "b" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} GiB"


def decrypt(blob: bytes) -> bytes:
    """Расшифровать бэкап приватным ключом. Ошибка — понятная причина."""
    import decrypt_backup
    if not os.path.isfile(PRIVATE_KEY):
        raise ValueError(f"нет приватного ключа: {PRIVATE_KEY}")
    with open(PRIVATE_KEY, "rb") as handle:
        private_pem = handle.read()
    return decrypt_backup.decrypt_blob(blob, private_pem)


def show(plain: bytes) -> None:
    """Показать содержимое архива, НЕ печатая значения ключей."""
    # ОДНО открытие архива на весь разбор. Раньше `tarfile.open` вызывался внутри
    # цикла, то есть gzip распаковывался заново для каждого файла — на архиве с
    # десятками файлов это заметная и бессмысленная работа.
    #
    # ONE open for the whole listing. `tarfile.open` used to be called inside the
    # loop, re-inflating the gzip stream once per member — needless work that grows
    # with the archive.
    try:
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tar:
            for member in tar.getmembers():
                kind = "dir " if member.isdir() else "file"
                print(f"      {kind} {member.size:>8} b  {member.name}")
            # `key=value` — формат WireGuard-конфига и .env. `key: value` — формат
            # YAML (docker-compose.yml), где лежат те же пароли. Раньше шаблон
            # требовал `=`, поэтому `POSTGRES_PASSWORD: hunter2` из compose-файла
            # не считался секретом и печатался целиком при `--list-contents`.
            #
            # `key=value` is the WireGuard/.env shape; `key: value` is the YAML
            # shape (docker-compose.yml), holding the same passwords. The pattern
            # required `=`, so a compose line was not counted as a secret and
            # `--list-contents` printed it in full.
            sensitive = re.compile(
                r"^\s*\w*(?:private|preshared|secret|password|token)\w*\s*[:=]", re.I)
            for member in tar.getmembers():
                if not member.isfile() or member.size > 200_000:
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                try:
                    text = handle.read().decode("utf-8", "replace")
                except Exception:
                    continue
                interesting = [l for l in text.split("\n")
                               if sensitive.match(l)]
                if interesting:
                    print(f"      ({member.name}: {len(interesting)} секрет(ов) "
                          f"скрыто при выводе)")
    except tarfile.TarError as exc:
        print(f"    (не tar.gz: {exc}; {len(plain)} байт)")


# -------------------------------------------------------------------- main
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Забрать и расшифровать бэкапы из S3.")
    parser.add_argument("--list", action="store_true", help="только перечислить")
    parser.add_argument("--host-dir", dest="host_dir",
                        help="каталог хоста внутри хранилища (host directory)")
    parser.add_argument("--name", help="метка архива (etc-wireguard, phobos, …)")
    parser.add_argument("--get", help="точный ключ объекта для одного файла")
    parser.add_argument("--out", default=DEFAULT_OUT, help="куда сохранять")
    parser.add_argument("--list-contents", action="store_true",
                        help="показать содержимое архива, не распаковывая")
    args = parser.parse_args(argv)

    # ВСЁ, ЧТО ЗДЕСЬ СОЗДАЁТСЯ, СОДЕРЖИТ СЕКРЕТЫ: расшифрованный .tar.gz — это
    # приватные ключи WireGuard и .env с паролями. С umask по умолчанию (022) они
    # получались 0644, то есть читаемыми для любого пользователя машины.
    #
    # EVERYTHING CREATED HERE HOLDS SECRETS: the decrypted .tar.gz contains
    # WireGuard private keys and .env files. With the default umask (022) they came
    # out 0644 — readable by every account on the machine. Set before any mkdir or
    # write so both the directory and the files inherit it.
    os.umask(0o077)

    settings = resolve(read_conf())
    require(settings)
    store = Store(settings)

    os.makedirs(args.out, exist_ok=True)
    try:
        if args.get:
            key = normalize_key(args.get)
            targets = [(display(key), -1, key)]
        else:
            every = store.list_objects()
            # Служебные объекты вроде `collect/<host>/.probe` доказывают, что хост
            # сходил в хранилище и подпись принята. Их не показываем, но и не
            # выбрасываем молча: по ним считается диагностика ниже.
            service = [(key, size) for key, size in every
                       if os.path.basename(key).startswith(".")]
            targets = [(display(key), size, key) for key, size in every
                       if not os.path.basename(key).startswith(".")]
            if args.host_dir:
                prefix = "/" + args.host_dir.strip("/") + "/"
                targets = [(p, s, k) for p, s, k in targets if p.startswith(prefix)]
            if args.name:
                # ТОЧНОЕ СОВПАДЕНИЕ ПО МЕТКЕ, А НЕ ПРЕФИКС. `startswith(name + "-")`
                # означал, что `--name wg` забирал и `wg-configs-…`: у наборов
                # `wg` и `wg-configs` общий префикс, и короткое имя тянуло чужие
                # архивы. Имя целиком — `${NAME}-${STAMP}.tar.gz.enc`, поэтому
                # шаблон ниже фиксирует и метку, и форму отметки времени.
                #
                # EXACT LABEL MATCH, NOT A PREFIX. `startswith(name + "-")` made
                # `--name wg` also fetch `wg-configs-…`, because the two presets
                # share a prefix. The full name is `${NAME}-${STAMP}.tar.gz.enc`, so
                # the pattern pins both the label and the timestamp shape.
                wanted = re.compile(
                    r"^" + re.escape(args.name) + r"-\d{8}T\d{6}Z\.tar\.gz\.enc$")
                targets = [(p, s, k) for p, s, k in targets
                           if wanted.match(os.path.basename(p))]

        if not targets:
            print("Ничего не найдено по заданным условиям.")
            if not args.get:
                _explain_empty(every, service, args)
            return 1

        print(f"=== найдено {len(targets)} файл(ов) ===")
        total = 0
        for path, size, _key in targets:
            if size >= 0:
                total += size
            print(f"  {human(size) if size >= 0 else '?':>10}  {path}")
        if total:
            print(f"  {'ИТОГО':>10}  {human(total)}")

        if args.list:
            return 0

        print()
        for path, _size, key in targets:
            local = os.path.join(args.out, os.path.basename(path))
            print(f"=== {path} ===")
            try:
                blob = store.get(key)
            except S3Error as exc:
                print(f"    скачать не удалось: {exc}")
                hint = exc.hint()
                if hint:
                    print(f"    {hint}")
                continue
            print(f"    скачано {human(len(blob))}")

            if not blob.startswith(b"VPSB"):
                with open(local, "wb") as handle:
                    handle.write(blob)
                print(f"    не зашифровано — сохранено как есть: {local}")
                continue

            try:
                plain = decrypt(blob)
            except ValueError as exc:
                print(f"    РАСШИФРОВАТЬ НЕ УДАЛОСЬ: {exc}")
                with open(local + ".enc", "wb") as handle:
                    handle.write(blob)
                print(f"    шифротекст сохранён: {local}.enc")
                continue

            arc = local[:-4] if local.endswith(".enc") else local
            with open(arc, "wb") as handle:
                handle.write(plain)
            print(f"    расшифровано {human(len(plain))} -> {arc}")
            if args.list_contents:
                show(plain)
        return 0
    except S3Error as exc:
        print(f"хранилище недоступно: {exc}", file=sys.stderr)
        hint = exc.hint()
        if hint:
            print(f"  {hint}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
