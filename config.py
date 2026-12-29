import json
from pathlib import Path


CONFIG_PATH = Path("config.json")

"""Возвращает содержимое файла config.json"""
def get_config() -> dict:
    if not CONFIG_PATH.exists(): # Если файла нет
        return create_config() # Создаём его
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


"""Сохраняет обновлённое содержимое файла config.json"""
def update_config(config: dict) -> None:
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=4, default=str)


"""Создаёт файл config.json"""
def create_config() -> dict:
    base_dir = Path(__file__).resolve().parent # Папка, где находится файл config.py
    default_config = {
        "cert_dir": str(base_dir / "certs"),
        "database_dir": str(base_dir / "databases"),
        "input_dir": str(base_dir / "input"),
        "output_dir": str(base_dir / "output"),
        "cert": str(base_dir / "certs" / "base_cert.json"),
        "database": str(base_dir / "databases" / "base_database.db"),
    }

    for key in ("cert_dir", "database_dir", "input_dir", "output_dir"):
        Path(default_config[key]).mkdir(parents=True, exist_ok=True)

    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(default_config, f, ensure_ascii=False, indent=4, default=str)

    return default_config