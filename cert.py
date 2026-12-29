import json
from pathlib import Path


"""Возвращает содержимое файла certs"""
def get_certs(config: dict) -> dict:
    cert_path = Path(config["cert"])
    if not cert_path.exists(): # Если файла нет
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        update_certs(config, {}) # Создаём json с пустой таблицей
        return {} # Возвращает тоже пустую таблицу
    with open(cert_path, "r", encoding="utf-8") as f:
        return json.load(f)


"""Сохраняет обновлённую таблицу с сертификатами"""
def update_certs(config: dict, certs: dict) -> None:
    cert_path = Path(config["cert"])
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    with open(cert_path, "w", encoding="utf-8") as f:
        json.dump(certs, f, ensure_ascii=False, indent=4, default=str)