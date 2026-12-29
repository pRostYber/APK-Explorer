import zipfile
import re
from pathlib import Path


"""Возвращает список путей всех апк в папке входа"""
# Переименовать в get_apk_paths?
def find_apk_paths(input_dir: str | Path) -> list:
    return list(Path(input_dir).rglob("*.apk"))


"""Проверка целостности APK"""
def is_valid_apk(apk_path: str | Path) -> bool:
    # Проверяем, действительно ли путь ведёт к файлу
    if not Path(apk_path).is_file():
        return False

    # Проверяем файл на структуру ZIP
    if not zipfile.is_zipfile(apk_path):
        return False

    # Пробуем открыть файл
    try:
        with zipfile.ZipFile(apk_path, "r") as apk_file:
            if apk_file.testzip():
                return False

            return "AndroidManifest.xml" in apk_file.namelist()
    # Обрабатываем исключение BadZipFile
    except (zipfile.BadZipFile, OSError):
        return False


"""Проверка строки на хеш sha256"""
def is_sha256(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{64}", text))