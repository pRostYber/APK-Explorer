from pathlib import Path


"""Выводит информацию о APK после анализа и сортировки"""
def print_apk_data(apk_path: Path | None, new_apk_path: Path | None, apk_data: dict | None) -> None:
    print("\n--- ИНФОРМАЦИЯ О APK ---")
    if apk_path and new_apk_path:
        print(f"old_apk_name: {apk_path.name}")
        print(f"new_apk_name: {new_apk_path.name}")
        print(f"old_apk_path: {apk_path}")
        print(f"new_apk_path: {new_apk_path}")
        print("")

    if apk_data:
        print(f"    01. apk_hash: ........ {apk_data['apk_hash']}")
        print(f"    02. cert_hash: ....... {apk_data['cert_hash']}")
        print(f"    03. file_size: ....... {(apk_data['file_size'] or 0) // (1024 ** 2)} МБ")
        print(f"    04. build_timestamp: . {apk_data['build_timestamp']}")
        print(f"    05. package_name: .... {apk_data['package_name']}")
        print(f"    06. app_name: ........ {apk_data['app_name']}")
        print(f"    07. version_code: .... {apk_data['version_code']}")
        print(f"    08. version_name: .... {apk_data['version_name']}")
        print(f"    09. min_sdk: ......... {apk_data['min_sdk']}")
        print(f"    10. target_sdk: ...... {apk_data['target_sdk']}")
        print(f"    11. max_sdk: ......... {apk_data['max_sdk']}")
        print(f"    12. architectures: ... {apk_data['architectures']}")


"""Обновляет статистику анализа папки входа"""
def update_stat(certs: dict, stat: dict, apk_data: dict) -> None:
    cert_hash = apk_data['cert_hash']
    folder = certs.get(cert_hash)
    if folder:
        stat['sort_dirs'][folder] = stat['sort_dirs'].get(folder, 0) + 1
    else:
        stat['sort_dirs']['output_dir'] += 1


"""Выводит результат анализа папки входа"""
# Стоит переименовать в print_stat
def print_result(config: dict, stat: dict) -> None:
    print("\n--- ИТОГИ АНАЛИЗА ---")
    print(f"ВХОДЯЩАЯ ПАПКА: {config['input_dir']}")
    print(f"ВСЕГО ПРОАНАЛИЗИРОВАНО: {stat['total']} APK")

    print("\nИЗ НИХ:")
    print(f"- НОВЫХ: {stat['new_apk']}")
    print(f"- ДУБЛИКАТОВ: {stat['old_apk']}")
    print(f"- ПОВРЕЖДЁННЫХ: {stat['broken_apk']}")

    print("\nОТСОРТИРОВАНО:")
    for key, value in stat['sort_dirs'].items():
        print(f"- {key}: {value}")