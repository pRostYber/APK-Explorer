import shutil
from pathlib import Path


"""Формирует новый путь APK для/после сортировки, поправляет имя файла для защиты от одноимённых файлов"""
def get_new_apk_path(folder: Path, apk_path: Path) -> Path:
    new_apk_path = folder / apk_path.name
    if not new_apk_path.exists():
        return new_apk_path

    num = 1
    while True:
        new_name = f"{apk_path.stem} ({num}){apk_path.suffix}"
        new_apk_path = folder / new_name
        if not new_apk_path.exists():
            return new_apk_path
        num += 1


"""Сортирует APK по новому пути в папку выхода"""
def sort_apk(config: dict, certs: dict, apk_path: Path, apk_data: dict) -> Path:
    # Если APK имеет cert_hash, который сохранён в certs, то берём часть пути для него оттуда
    # Если не имеет, то конечный путь апк - output_dir
    output_dir = Path(config['output_dir'])

    cert_hash = apk_data['cert_hash']
    build_timestamp = apk_data['build_timestamp']
    version_name = apk_data['version_name'] or "unknown_version"

    sort_param = version_name
    folder = certs.get(cert_hash) if cert_hash else None
    folder = output_dir / folder / sort_param if folder else output_dir / sort_param

    folder.mkdir(parents=True, exist_ok=True)
    new_apk_path = get_new_apk_path(folder, apk_path) # Защита от повторяющихся имён файлов

    shutil.move(apk_path, new_apk_path)

    return new_apk_path


"""Сортирует сломанный APK по новому пути в папку брака"""
def sort_broken_apk(config: dict, apk_path: Path) -> Path:
    folder = Path(config['output_dir']) / "broken"
    folder.mkdir(parents=True, exist_ok=True)
    new_apk_path = get_new_apk_path(folder, apk_path)

    shutil.move(apk_path, new_apk_path)

    return new_apk_path