#!/usr/bin/env python3
"""decrypt_backup.py — расшифровать бэкап, созданный tools/secure_backup.sh.

ГДЕ ЭТО ЗАПУСКАЕТСЯ / WHERE THIS RUNS
    Только на машине оператора. Здесь лежит приватный ключ; на хостах его нет.
    Ни один VPS не может расшифровать ни свой, ни чужой бэкап.

ЗАЧЕМ ОТДЕЛЬНЫЙ СКРИПТ
    Утилита `age`/`gpg` на машине оператора отсутствует, а приватный ключ — это
    обычный RSA-PEM. Python умеет RSA-OAEP и AES-CBC напрямую, поэтому
    восстановление не зависит от того, что установлено в системе.

ФОРМАТ ФАЙЛА (его пишет secure_backup.sh)
    'VPSB'                      4 байта, маркер формата
    '<8 цифр>'                  8 байт ASCII, длина завернутого ключа
    wrapped key                 RSA-4096-OAEP-SHA256, обычно 512 байт
    IV                          16 байт, AES-CBC
    ciphertext                  AES-256-CBC, PKCS#7 padding
    tag                         HMAC-SHA256, 32 байта, в КОНЦЕ файла

    Поддерживается ТОЛЬКО этот формат (v2). Архивы v1 — те, где мастер-ключ был
    32 байта и тега не было, — намеренно НЕ читаются: без HMAC повреждение
    шифротекста не обнаруживается, и восстановление молча вернуло бы неверные
    данные. Перевыпустите такой архив текущей версией secure_backup.sh.

Использование:
    python tools/decrypt_backup.py --key backup-keys/backup-private.pem FILE
    python tools/decrypt_backup.py --key ... --out ./restored FILE
"""
from __future__ import annotations

import argparse
import hashlib
import hashlib
import hmac
import os
import sys

MAGIC = b"VPSB"


def _load_crypto():
    """Import the crypto primitives, tolerating a uv cache path.

    Возвращает модули или завершает работу с понятным сообщением: без них
    расшифровать нечем, и молча падать нельзя.
    """
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        return hashes, serialization, padding, Cipher, algorithms, modes
    except ImportError:
        pass
    # Fallback: a uv cache may hold the wheel without it being installed.
    import glob
    for base in (os.path.expanduser("~/.cache/uv"),
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), "uv")):
        if not base:
            continue
        for path in glob.glob(os.path.join(base, "cache", "archive-v0", "*")):
            if path not in sys.path:
                sys.path.append(path)
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        return hashes, serialization, padding, Cipher, algorithms, modes
    except ImportError as exc:
        sys.exit(f"Нужен пакет `cryptography`: {exc}\n"
                 f"Установить: pip install cryptography")


def decrypt_blob(blob: bytes, private_pem: bytes) -> bytes:
    """Расшифровать один файл. Бросает ValueError с понятной причиной.

    ПОРЯДОК ВАЖЕН: сначала HMAC, потом AES. Архив едет через сеть (раньше — по
    открытому FTP, теперь S3 по HTTPS), и подмена шифротекста — реальный сценарий. Проверка тега ДО расшифровки
    означает, что повреждённые данные не доходят до AES вообще, поэтому
    padding-oracle невозможен.

    ORDER MATTERS: HMAC first, AES second. These files cross the network (plain FTP
    before, S3 over HTTPS now), so ciphertext tampering is a real scenario. Verifying the tag BEFORE decryption
    means damaged data never reaches AES, which rules out a padding oracle.

    v1 archives (32-byte master key, no tag) are REFUSED, not tolerated. They
    cannot be authenticated, so a restore could silently return corrupted data.
    """
    hashes, serialization, padding, Cipher, algorithms, modes = _load_crypto()

    if not blob.startswith(MAGIC):
        raise ValueError(
            "файл не начинается с VPSB — это не бэкап от secure_backup.sh. "
            "Если данные не зашифрованы, НЕ загружайте их никуда.")

    try:
        claimed = int(blob[4:12])
    except ValueError:
        raise ValueError("повреждён заголовок: длина ключа не читается")

    # Минимум: заголовок + ключ + IV + хотя бы один блок шифротекста + тег.
    if len(blob) < 12 + claimed + 16 + 16:
        raise ValueError(
            f"файл слишком короткий: {len(blob)} байт при заявленных "
            f"{claimed} байтах ключа. Он обрезан при передаче.")

    start = 12
    wrapped = blob[start:start + claimed]
    iv = blob[start + claimed:start + claimed + 16]
    rest = blob[start + claimed + 16:]

    if len(wrapped) != claimed:
        raise ValueError(f"файл обрезан: ожидалось {claimed} байт ключа, "
                         f"найдено {len(wrapped)}")
    if len(iv) != 16:
        raise ValueError(f"IV повреждён: {len(iv)} байт вместо 16")

    key = serialization.load_pem_private_key(private_pem, password=None)
    try:
        master_key = key.decrypt(
            wrapped,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None))
    except Exception as exc:
        raise ValueError(
            f"ключ не разворачивается: {type(exc).__name__}. "
            f"Либо это не тот приватный ключ, либо файл изменён. "
            f"Подмена данных тоже даёт эту ошибку — так и задумано.") from exc

    # --- format version, decided by the wrapped key length
    #
    # ONLY v2 IS ACCEPTED. A 32-byte master key means a v1 archive, which carries no
    # HMAC and therefore cannot be authenticated: a single flipped bit inside a
    # non-final CBC block leaves PKCS#7 padding valid and the corrupted plaintext
    # decrypts "successfully". These files travel the network, so silent
    # corruption is not hypothetical, and a restore that quietly returns wrong data
    # is worse than a restore that refuses.
    #
    # v1 support was removed deliberately, with archives in hand — see
    # docs/backups.md for the migration note. There is no flag to re-enable it:
    # an opt-in switch would be the very hole it closes.
    if len(master_key) != 64:
        raise ValueError(
            f"формат v1 не поддерживается: развёрнутый ключ {len(master_key)} байт "
            f"вместо 64. Архив снят старой версией secure_backup.sh, до появления "
            f"HMAC, и не может быть аутентифицирован. Перевыпустите его текущей "
            f"версией: / v1 format is not supported (no HMAC). Re-take this archive "
            f"with the current secure_backup.sh.")

    ciphertext, expected_tag = rest[:-32], rest[-32:]
    if len(expected_tag) != 32 or len(ciphertext) < 16:
        raise ValueError(
            f"файл слишком короткий для формата v2: {len(blob)} байт. "
            f"Он обрезан при передаче.")
    aes_key, mac_key = master_key[:32], master_key[32:]
    authenticated = blob[:-32]
    actual_tag = hmac.new(mac_key, authenticated, hashlib.sha256).digest()
    # compare_digest: сравнение с постоянным временем, чтобы тег нельзя было
    # подобрать по времени ответа.
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise ValueError(
            "HMAC verification failed: archive was tampered with or corrupted")

    decryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    if not padded:
        return b""
    pad = padded[-1]
    if pad < 1 or pad > 16 or padded[-pad:] != bytes([pad]) * pad:
        raise ValueError("неверный padding: ключ подошёл, но данные повреждены")
    return padded[:-pad]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Расшифровать бэкап, созданный tools/secure_backup.sh.")
    parser.add_argument("archive", help="файл .tar.gz.enc")
    parser.add_argument("--key", required=True, help="приватный ключ PEM")
    parser.add_argument("--out", help="куда записать (по умолчанию — stdout)")
    parser.add_argument("--list", action="store_true",
                        help="только показать содержимое tar, не распаковывая")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.archive):
        sys.exit(f"нет файла: {args.archive}")
    if not os.path.isfile(args.key):
        sys.exit(f"нет приватного ключа: {args.key}")

    with open(args.key, "rb") as fh:
        private_pem = fh.read()
    with open(args.archive, "rb") as fh:
        blob = fh.read()

    try:
        plain = decrypt_blob(blob, private_pem)
    except ValueError as exc:
        sys.exit(f"Не удалось расшифровать: {exc}")

    sys.stderr.write(
        f"Расшифровано {len(plain)} байт "
        f"(sha256 {hashlib.sha256(plain).hexdigest()[:16]})\n")

    if args.list:
        import io
        import tarfile
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tar:
            for member in tar.getmembers():
                sys.stdout.write(f"{member.size:>10}  {member.name}\n")
        return 0

    if args.out:
        # ВЫХОДНОЙ ФАЙЛ СОДЕРЖИТ СЕКРЕТЫ. Это расшифрованный tar.gz: приватные
        # ключи WireGuard, .env с паролями. С umask по умолчанию (022) Python
        # создаёт файл 0644, то есть читаемым для любого пользователя машины —
        # шифрование архива обесценивается одним `open(..., "wb")`.
        #
        # THE OUTPUT HOLDS SECRETS. This is the decrypted tar.gz: WireGuard private
        # keys, .env files with passwords. Under the default umask (022) Python
        # creates it 0644, readable by every account on the machine, which undoes
        # the archive encryption with one `open(..., "wb")`.
        #
        # The umask is set immediately before the write and restored afterwards, so
        # it cannot leak into unrelated code that runs later.
        previous_umask = os.umask(0o077)
        try:
            with open(args.out, "wb") as fh:
                fh.write(plain)
            # umask only governs CREATION. A file that already existed keeps its old
            # mode, so it is enforced explicitly as well.
            os.chmod(args.out, 0o600)
        finally:
            os.umask(previous_umask)
        sys.stderr.write(f"Записано: {args.out} (права 0600)\n")
    else:
        sys.stdout.buffer.write(plain)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
