from pathlib import Path

from database import init_db, insert_db, get_apk_by_hash, get_apk_by_index, get_all_apk, delete_apk_by_hash, delete_apk_by_index
from discovery import find_apk_paths, is_valid_apk, is_sha256
from inspector import get_apk_hash, inspect_apk
from reporter import update_stat, print_apk_data, print_result
from sorter import sort_apk, sort_broken_apk


"""Анализ - рекурсивно анализирует APK из папки входа, создаёт их профили и заносит в базу данных."""
def analyze_apk(config: dict, certs: dict) -> None:
    init_db(config['database'])
    stat = { # Таблица статистики по текущему анализу
        "total": 0,
        "broken_apk": 0,
        "new_apk": 0,
        "old_apk": 0,
        "sort_dirs": {
            "output_dir": 0,
            "broken_apk": 0,
        }
    }

    # Список путей ко всем APK в папке входа
    apk_paths_list = find_apk_paths(config['input_dir'])
    for apk_path in apk_paths_list: # Циклом проходимся по каждому APK
        if is_valid_apk(apk_path): # Если APK не брак
            # Проверяем, есть ли этот APK уже в базе, чтобы не проверять ещё раз
            apk_hash = get_apk_hash(apk_path)
            if apk_data := get_apk_by_hash(config['database'], apk_hash):
                stat['old_apk'] += 1 # Если да, то добавляем его в статистику, как старый APK
            else:
                # Если нет, то начинаем сам анализ
                apk_data = inspect_apk(apk_path, apk_hash)
                if apk_data: # Если удалось собрать инфу о APK (apk_data - json таблица с инфой)
                    insert_db(config['database'], apk_data) # Сохраняем её в базу
                    stat['new_apk'] += 1 # Сохраняем статистику
                else: # Если нет
                    # Выполняем то же, что и при поломанном APK
                    new_apk_path = sort_broken_apk(config, apk_path)
                    print_apk_data(apk_path, new_apk_path, None)
                    stat['broken_apk'] += 1
                    stat['sort_dirs']['broken_apk'] += 1
                    continue

            # Новый путь к файлу
            new_apk_path = sort_apk(config, certs, apk_path, apk_data)
            print_apk_data(apk_path, new_apk_path, apk_data) # Вывод инфы о APK
            update_stat(certs, stat, apk_data) # Заносим в статистику валидный APK
        else: # Если брак: битый файл, переименованный .txt, редкий формат .zip
            new_apk_path = sort_broken_apk(config, apk_path) # Новый путь к файлу
            print_apk_data(apk_path, new_apk_path, None) # Выписываем старый и новый путь к APK
            # Записываем сломанный APK в статистику
            # Да, тут 2 папки под одну задачу
            # Я просто не придумал как иначе красиво прописать таблицу статистики
            stat['broken_apk'] += 1
            stat['sort_dirs']['broken_apk'] += 1

    # Итоговая статистика по анализу
    stat['total'] = len(apk_paths_list)
    print_result(config, stat)


"""Управление путями - изменение сохранённых путей в config.json для: папок, файла certs, базы данных."""
def configure_paths(config: dict) -> None:
    while True:
        print("\n--- Управление путями ---")
        print(f"1. Папка списков сертификатов: {config['cert_dir']}")
        print(f"2. Папка баз данных: {config['database_dir']}")
        print(f"3. Папка входа: {config['input_dir']}")
        print(f"4. Папка выхода: {config['output_dir']}")
        print(f"5. Текущий список сертификатов: {config['cert']}")
        print(f"6. Текущая база данных: {config['database']}")
        print("return - Назад")

        update_path = input("\nОжидается действие: ").strip()

        if update_path == "return":
            break

        elif not update_path.isdigit(): # Если введено не число (и не return ранее)
            print("ERROR: Выбор не найден.")
            continue

        # Если введено число и от 1 до 4 включительно
        # Настройка путей папок
        elif update_path.isdigit() and (4 >= int(update_path) >= 1):
            raw_path = input("\nВведите новый путь: ").strip().strip('"').strip("'")

            if raw_path == "return":
                continue

            elif not raw_path:
                print("ERROR: Путь не может быть пустым.")
                continue

            new_path = Path(raw_path)
            if update_path == "1": # Сертификаты
                if new_path.exists(): # Если новая папка существует
                    config['cert_dir'] = str(new_path)
                else:
                    print("ERROR: Папка для сертификатов не найдена.")

            elif update_path == "2": # База данных
                if new_path.exists(): # Если новая папка существует
                    config['database_dir'] = str(new_path)
                else:
                    print("ERROR: Папка баз данных не найдена.")

            elif update_path == "3": # Папка входа
                if new_path.exists(): # Если новая папка существует
                    config['input_dir'] = str(new_path)
                else:
                    print("ERROR: Папка входа не найдена.")

            elif update_path == "4": # Папка выхода
                # Кажется, сюда можно вписать что угодно
                config['output_dir'] = str(new_path)

        # Если введено число и от 5 до 6 включительно
        # Настройка путей файлов
        elif update_path.isdigit() and (6 >= int(update_path) >= 5):
            if update_path == "5":
                # Выводит все файлы certs, чтоб видеть какие вообще есть
                print("\n--- Списки сертификатов ---")
                n = 1
                certs = list(Path(config['cert_dir']).glob("*.json"))
                for file in certs:
                    stem = Path(file).stem
                    print(f"{n}. {stem}")
                    n += 1
                print("return - Назад")

                choice = input("\nВведите имя существующего или нового списка: ").strip()

                if choice == "return":
                    continue
                elif choice: # Формируем новый путь по введённому имени файла
                    config['cert'] = str(Path(config['cert_dir']) / (f"{choice}.json"))

            if update_path == "6":
                # Выводит все файлы базы данных, чтоб видеть какие вообще есть
                print("\n--- Списки баз данных ---")
                n = 1
                databases = list(Path(config['database_dir']).glob("*.db"))
                for file in databases:
                    stem = Path(file).stem
                    print(f"{n}. {stem}")
                    n += 1
                print("return - Назад")

                choice = input("\nВведите имя существующей или новой базы: ").strip()

                if choice == "return":
                    continue
                elif choice: # Формируем новый путь по введённому имени файла
                    config['database'] = str(Path(config['database_dir']) / (f"{choice}.db"))


"""Управление сертификатами - просмотр, добавление, удаление из .json-файла по пути ./certs/*.json (файл certs)."""
def configure_certs(config: dict, certs: dict) -> None:
    init_db(config['database'])

    while True:
        print("\n--- Управление сертификатами ---")
        print("1. Просмотр сертификатов")
        print("2. Добавление сертификата")
        print("3. Удаление сертификата")
        print("return - Назад")

        choice = input("\nОжидается действие: ").strip()

        if choice == "return":
            break

        # Выводит список сохранённых сертификатов из certs
        if choice == "1":
            print("\n--- Сохранённые сертификаты ---")
            print("Хеш сертификата: имя папки сортировки") # Не нравится мне эта строка

            i = 1
            for key, value in certs.items():
                print(f"{i}. {key}: {value}")
                i += 1

        # Сохранить хеш сертификата
        elif choice == "2":
            raw_input = input("\nВведите путь к APK, его номер или хеш в базе: ").strip().strip('"').strip("'")

            if raw_input == "return":
                continue

            # Поиск cert_hash по пути:
            elif Path(raw_input).exists():
                if not is_valid_apk(raw_input):
                    print("ERROR: Файл не является APK")
                    continue

                # Получаем хеш APK по введённому пути и ищем его в базе
                apk_hash = get_apk_hash(raw_input)
                if apk_data := get_apk_by_hash(config['database'], apk_hash):
                    cert_hash = apk_data['cert_hash'] # А если APK был не подписан?
                else: # Если в базе нет, то проводим анализ APK
                    apk_data = inspect_apk(raw_input, apk_hash)
                    if apk_data: # Если анализ что-то вернул
                        cert_hash = apk_data['cert_hash'] # А если APK был не подписан?
                    else:
                        # Здесь нет print("ERROR: ..."), так как он есть в inspect_apk()
                        continue

            # Поиск cert_hash по номеру APK в базе
            elif raw_input.isdigit():
                apk_data = get_apk_by_index(config['database'], int(raw_input))
                if not apk_data:
                    print("ERROR: Не удалось получить apk_data через get_apk_by_index()")
                    continue
                cert_hash = apk_data['cert_hash']

            # Поиск cert_hash по хешу APK в базе
            elif is_sha256(raw_input.lower()):
                apk_data = get_apk_by_hash(config['database'], raw_input.lower())
                if not apk_data:
                    print("ERROR: Не удалось получить apk_data через get_apk_by_hash()")
                    continue
                cert_hash = apk_data['cert_hash']

            # Обработка исключений
            else:
                print("ERROR: Не удалось распознать путь, номер или SHA-256 хеш.")
                continue

            # Проверяем наличие сертификата: APK может быть проанализирован, но не иметь подписи.
            if not cert_hash:
                print("ERROR: APK не подписан, сертификата нет.")
                continue

            # Получение имени папки для сортировки APK с этим сертификатом
            # TODO: Нужна защита от недопустимых символов
            folder_name_input = None
            while not folder_name_input:
                folder_name_input = input("\nВведите имя папки: ").strip()

                if not folder_name_input:
                    print("ERROR: Недопустимое имя для папки!")

            certs[cert_hash] = folder_name_input
            print(f"\nСертификат сохранён: {cert_hash} -> {folder_name_input}")

        # Удаление сертификата
        elif choice == "3":
            choice = input("\nВведите номер хеша или сам хеш сертификата: ").strip().strip('"').strip("'")

            # Получение хешей сертификатов из файла certs (атрибуты json таблицы из этого файла)
            sort_certs = certs.keys()

            # Прерываем действие
            if choice == "return":
                continue

            # Удаление по номеру сертификата
            elif choice.isdigit(): # Если в строке только число
                # Если введено число больше нуля и меньше или равное числу хешей
                if 0 < int(choice) <= len(sort_certs):
                    # Находим выбранный хеш
                    # int(choice) - 1, так как в Python счёт в таблицах идёт от нуля
                    cert_key = list(sort_certs)[int(choice) - 1]
                    certs.pop(cert_key) # Удаляем атрибут по имени
                    print("Сертификат успешно удалён.")
                else:
                    print("ERROR: Сертификата под таким номером нет.")


            # Удаление по точному хешу сертификата
            elif is_sha256(choice.lower()): # Если введён хеш
                if choice.lower() in sort_certs: # Ищем его по нижнему регистру среди списка хешей
                    certs.pop(choice.lower()) # Если нашли, то удаляем также по нижнему регистру
                    print("Сертификат успешно удалён.")
                else:
                    print("ERROR: Сертификат не найден.")

            # Обработка исключений
            else:
                print("ERROR: Действие не найдено.")
                continue
        else:
            print("ERROR: Действие не найдено.")


"""Управление базой - просмотр всех или конкретного APK в базе, удаление конкретного APK."""
def manage_db(config: dict) -> None:
    while True:
        print("\n--- Управление базой ---")
        print("1. Просмотр всех APK")
        print("2. Просмотр APK")
        print("3. Удалить объект")
        print("return - назад")

        choice = input("\nОжидается действие: ").strip().strip('"').strip("'")


        if choice == "return":
            break

        elif choice == "1":
            apk_keys = { # Базовые настройки просмотра
                "apk_hash": False,
                "cert_hash": False,
                "file_size": True,
                "build_timestamp": True,
                "package_name": True,
                "app_name": True,
                "version_code": False,
                "version_name": True,
                "min_sdk": False,
                "target_sdk": False,
                "max_sdk": False,
                "architectures": False,
            }

            while True:
                # Выводит базовые настройки просмотра
                print("\n--- Настройки вывода по атрибутам ---")
                print("Чтобы изменить вывод атрибута, введите его номер.")
                n = 1
                for key, value in apk_keys.items():
                    print(f"{n}. {key}: {value}")
                    n += 1
                print("run - продолжить")
                print("return - назад")

                choice = input("\nОжидается действие: ").strip()

                if choice == "run":
                    n = 1
                    apk_list = get_all_apk(config['database'], apk_keys) # Сюда нужно передавать список атрибутов
                    for apk in apk_list:
                        print(f"{n}: {apk}")
                        n += 1
                    break
                elif choice == "return":
                    break
                elif not choice.isdigit(): # Если не число, не run и не return
                    print("ERROR: Неверный запрос.")
                elif 12 >= int(choice) >= 1: # Если число от 1 до 12 включительно
                    keys = list(apk_keys.keys()) # Получаем список атрибутов таблицы базовых настроек
                    key = keys[int(choice) - 1] # Ищем атрибут в таблице по номеру
                    apk_keys[key] = not apk_keys[key] # Инвертируем булевое значение атрибута базовых настроек

        # Вывод инфы о APK из базы по хешу и номеру в базе
        elif choice == "2":
            apk_index = input("\nВведите номер APK в базе или его apk_hash: \n").strip().lower()

            if apk_index.isdigit(): # Если введено число
                apk_data = get_apk_by_index(config['database'], int(apk_index))
            else: # Если нет, то это хеш # TODO: Нужна проверка is_sha256()
                apk_data = get_apk_by_hash(config['database'], apk_index)

            if apk_data: # Если прошлые функции вернули инфу о APK
                # Выводим её
                print_apk_data(None, None, apk_data)
            else:
                print("ERROR: APK не был найден.")

        # Удаление APK из базы по хешу и номеру в базе
        elif choice == "3":
            apk_index = input("\nВведите номер APK в базе или его apk_hash: \n").strip().lower()

            if apk_index.isdigit(): # Если введено число
                result = delete_apk_by_index(config['database'], int(apk_index))
            else: # Если нет, то это хеш # TODO: Нужна проверка is_sha256()
                result = delete_apk_by_hash(config['database'], apk_index)

            if result:
                print("APK удалён из базы.")
            else:
                print("ERROR: APK не был найден.")