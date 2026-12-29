from config import get_config, update_config
from cert import get_certs, update_certs
from pipeline import analyze_apk, configure_paths, configure_certs, manage_db


def main(config: dict, certs: dict) -> None:
    while True:
        print("\n--- APK EXPLORER ---")
        print("1. Начать анализ")
        print("2. Управление путями")
        print("3. Управление сертификатами")
        print("4. Управление базой данных")
        print("exit - Выйти")

        choice = input("\nОжидается действие: ").strip()

        if choice == "1":
            analyze_apk(config, certs)
        elif choice == "2":
            configure_paths(config) # Настройка config.json
            update_config(config) # Обновление config.json
            # Обновляем список certs в памяти, ибо путь к файлу мог быть изменён
            certs = get_certs(config)
        elif choice == "3":
            configure_certs(config, certs) # Настройка json файла certs
            update_certs(config, certs) # Обновление json файла certs
        elif choice == "4":
            manage_db(config)
        elif choice == "exit":
            break
        else:
            print("ERROR: Действие не найдено.")


if __name__ == '__main__':

    config = get_config() # Получение путей (файл config.json)
    certs = get_certs(config) # Получение сохранённых сертификатов
    main(config, certs)