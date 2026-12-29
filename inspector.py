import hashlib
import zipfile
from androguard.core.apk import APK
from pathlib import Path
from loguru import logger
logger.disable("androguard")

"""Безопасно преобразует строку в число"""
def _to_int(value: str | int | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


"""Получение хеша содержимого APK"""
def get_apk_hash(apk_path: str | Path) -> str:
    apk_hash = hashlib.sha256()
    with open(apk_path, 'rb') as f:
        while chunk := f.read(65536):
            apk_hash.update(chunk)
    return apk_hash.hexdigest()


"""Получение хеша сертификата v1"""
def get_cert_hash(apk_file: APK) -> str | None:
    # Получаем сертификаты
    certs = apk_file.get_certificates()
    if not certs: # Если APK не подписан
        return None # то возвращаем None
    cert_hash = certs[0].sha256_fingerprint # Получаем хеш сертификата в sha256
    # Убираем из хеша двоеточия, пробелы, возводим всё в нижний регистр
    return cert_hash.replace(":", "").replace(" ", "").lower()


"""Возвращает вес APK в байтах"""
def get_file_size(apk_path) -> int:
    return apk_path.stat().st_size


"""Возвращает время сборки APK"""
def get_build_timestamp(apk_path: Path) -> str:
    with zipfile.ZipFile(apk_path) as f:
        t = f.getinfo("AndroidManifest.xml").date_time
    return f"{t[0]}-{t[1]:02d}-{t[2]:02d} {t[3]:02d}-{t[4]:02d}-{t[5]:02d}"


"""Возвращает имя пакета приложения"""
def get_package_name(apk_file: APK) -> str:
    return apk_file.get_package()

"""Возвращает имя приложения"""
def get_app_name(apk_file: APK) -> str | None:
    return apk_file.get_app_name()


"""Возвращает версию кода приложения"""
def get_version_code(apk_file: APK) -> int | None:
    return _to_int(apk_file.get_androidversion_code())


"""Возвращает имя версии приложения"""
def get_version_name(apk_file: APK) -> str | None:
    return apk_file.get_androidversion_name()


"""Возвращает минимальную версию Android"""
def get_min_sdk(apk_file: APK) -> int | None:
    return _to_int(apk_file.get_min_sdk_version())


"""Возвращает целевую версию Android"""
def get_target_sdk(apk_file: APK) -> int | None:
    return _to_int(apk_file.get_target_sdk_version())


"""Возвращает максимальную версию Android"""
def get_max_sdk(apk_file: APK) -> int | None:
    return _to_int(apk_file.get_max_sdk_version())


"""Возвращает список поддерживаемых архитектур APK"""
def get_architectures(apk_file: APK) -> str | None:
    architectures = set()

    for name in apk_file.get_files():
        if name.startswith("lib/") and (len(parts := name.split("/")) >= 3) and parts[1]:
            architectures.add(parts[1])

    return ", ".join(sorted(architectures)) if architectures else None


"""Собирает информацию о APK в одну таблицу и возвращает её"""
def inspect_apk(apk_path: str, apk_hash: str | None) -> dict | None:
    try:
        apk_file = APK(apk_path)
        apk_path = Path(apk_path)

        return {
            "apk_hash": get_apk_hash(apk_path) if (apk_hash is None) else apk_hash,
            "cert_hash": get_cert_hash(apk_file),
            "file_size": get_file_size(apk_path),
            "build_timestamp": get_build_timestamp(apk_path),
            "package_name": get_package_name(apk_file),
            "app_name": get_app_name(apk_file),
            "version_code": get_version_code(apk_file),
            "version_name": get_version_name(apk_file),
            "min_sdk": get_min_sdk(apk_file),
            "target_sdk": get_target_sdk(apk_file),
            "max_sdk": get_max_sdk(apk_file),
            "architectures": get_architectures(apk_file)
        }
    except Exception as e:
        print(f"ERROR: Не удалось проанализировать {apk_path}: {e}")
        return None