#!/usr/bin/env python3
"""fetch_backup.py — забрать файлы с FTP-хранилища и расшифровать их.

ЗАЧЕМ / WHY
    secure_backup.sh умеет только ОТПРАВЛЯТЬ. Обратной половины не было: чтобы
    получить файл, приходилось вручную вспоминать curl-команды. Скрипт закрывает
    эту дыру — он перечисляет хранилище, скачивает нужное и, если файл
    зашифрован, расшифровывает его приватным ключом.

    secure_backup.sh only UPLOADS. This is the other half: list the store, fetch
    what you need, and decrypt it with the private key.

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

Пароль FTP берётся из переменной окружения BACKUP_FTP_PASS или из файла
~/.vps-backup.conf, чтобы не попадать в историю команд.
"""
from __future__ import annotations

import argparse
import ftplib
import io
import os
import re
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

# Адрес хранилища НЕ зашит: файл лежит в публичном репозитории. Он берётся из
# переменной окружения или из ~/.vps-backup.conf.
# The store address is NOT hardcoded: this file is published. It comes from the
# environment or from ~/.vps-backup.conf.
DEFAULT_HOST = os.environ.get("BACKUP_FTP_HOST", "")
DEFAULT_USER = os.environ.get("BACKUP_FTP_USER", "")
DEFAULT_DIR = os.environ.get("BACKUP_FTP_DIR", "/")
DEFAULT_OUT = os.path.join(PROJECT, "backup-downloads")
PRIVATE_KEY = os.path.join(PROJECT, "backup-keys", "backup-private.pem")
ARCHIVE_RE = re.compile(r"^(.+)-(\d{8}T\d{6}Z)\.tar\.gz\.enc$")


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
                conf[key.strip()] = value.strip()
    return conf


def connect(args) -> ftplib.FTP:
    conf = read_conf()
    host = args.host or DEFAULT_HOST or conf.get("host")
    port = args.port or int(conf.get("port") or 21)
    user = args.user or DEFAULT_USER or conf.get("user")
    password = os.environ.get("BACKUP_FTP_PASS") or conf.get("pass")
    if not host:
        sys.exit(
            "не задан адрес хранилища.\n"
            "  Задайте BACKUP_FTP_HOST, либо строку host= в ~/.vps-backup.conf.\n"
            "  Адрес намеренно не зашит в скрипт: он публикуется.")
    if not user or not password:
        sys.exit(
            "нет доступа к FTP.\n"
            "  Задайте BACKUP_FTP_USER и BACKUP_FTP_PASS, либо строки\n"
            "  user= и pass= в ~/.vps-backup.conf")
    ftp = ftplib.FTP()
    ftp.connect(host, port, timeout=60)
    ftp.login(user, password)
    ftp.set_pasv(True)
    return ftp


def walk(ftp: ftplib.FTP, path: str = "/", depth: int = 0) -> list:
    """Рекурсивно перечислить файлы. -> [(путь, размер)]"""
    if depth > 3:
        return []
    entries = []
    try:
        listing = []
        ftp.retrlines(f"LIST {path}", listing.append)
    except ftplib.error_perm as exc:
        sys.stderr.write(f"  не прочитать {path}: {exc}\n")
        return []
    for line in listing:
        parts = line.split()
        if len(parts) < 9:
            continue
        name = " ".join(parts[8:])
        if name in (".", ".."):
            continue
        full = f"{path.rstrip('/')}/{name}"
        if line.startswith("d"):
            entries += walk(ftp, full, depth + 1)
        else:
            try:
                size = int(parts[4])
            except ValueError:
                size = 0
            entries.append((full, size))
    return entries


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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Забрать и расшифровать бэкапы с FTP.")
    parser.add_argument("--host", default=DEFAULT_HOST, help="адрес FTP")
    parser.add_argument("--port", type=int, default=21)
    parser.add_argument("--user", help="логин FTP (иначе из окружения/конфига)")
    parser.add_argument("--list", action="store_true", help="только перечислить")
    parser.add_argument("--host-dir", dest="host_dir",
                        help="каталог хоста внутри хранилища (host directory)")
    parser.add_argument("--name", help="метка архива (etc-wireguard, phobos, …)")
    parser.add_argument("--get", help="точный путь на FTP для одного файла")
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

    os.makedirs(args.out, exist_ok=True)
    ftp = connect(args)
    try:
        if args.get:
            targets = [(args.get, -1)]
        else:
            every = walk(ftp)
            targets = every
            if args.host_dir:
                prefix = "/" + args.host_dir.strip("/") + "/"
                targets = [(p, s) for p, s in targets if p.startswith(prefix)]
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
                targets = [(p, s) for p, s in targets
                           if wanted.match(os.path.basename(p))]

        if not targets:
            print("Ничего не найдено по заданным условиям.")
            return 1

        print(f"=== найдено {len(targets)} файл(ов) ===")
        total = 0
        for path, size in targets:
            if size >= 0:
                total += size
            print(f"  {human(size) if size >= 0 else '?':>10}  {path}")
        if total:
            print(f"  {'ИТОГО':>10}  {human(total)}")

        if args.list:
            return 0

        print()
        for path, size in targets:
            local = os.path.join(args.out, os.path.basename(path))
            print(f"=== {path} ===")
            buffer = io.BytesIO()
            try:
                ftp.retrbinary(f"RETR {path}", buffer.write)
            except ftplib.error_perm as exc:
                print(f"    скачать не удалось: {exc}")
                continue
            blob = buffer.getvalue()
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
    finally:
        try:
            ftp.quit()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
