# IS-MalwareLab

IS-MalwareLab — навчальний Python-застосунок на тему аналізу шкідливого програмного забезпечення (ШПЗ). Система поєднує desktop-інтерфейс, серверну частину, локальний карантин, збереження результатів аналізу та інтеграцію з VirusTotal API.

Власник продукту: ТОВ «CyberTech Solutions».

## Призначення програми
Програма призначена для безпечного навчального аналізу файлів: приймання файла, обчислення технічних ознак, оцінки ризику, збереження історії перевірок та централізованої роботи з даними через сервер.

## Основні можливості
- desktop-інтерфейс для завантаження і перевірки файлів;
- серверна обробка та збереження результатів;
- підтримка SQLite (локально) і PostgreSQL/Neon DB (через `DATABASE_URL`);
- ізоляція підозрілих файлів у `%LOCALAPPDATA%\IS-MalwareLab\quarantine`;
- збереження результатів аналізу в окремому каталозі;
- клієнт-серверна взаємодія через HTTP API;
- інтеграція з VirusTotal API (`vt_api.py`) за наявності ключа.

## Робочі дані застосунку
Усі робочі дані застосунку зберігаються у writable user data directory:

`%LOCALAPPDATA%\IS-MalwareLab`

Підкаталоги:
- `server_data` — службові дані сервера (SQLite `parser_server.db`);
- `quarantine` — карантин і `index.json`;
- `results` — результати аналізу;
- `logs` — журнали застосунку;
- `database` — локальна БД `antivirus.db` і `database_url.txt`.

Папка встановлення (наприклад, `Program Files`) не використовується для запису робочих файлів.

## Структура проєкту
| Файл / каталог | Призначення |
|---|---|
| `main.py` | основна точка входу |
| `desktop_app.py` | запуск desktop-версії |
| `gui.py` | графічний інтерфейс |
| `database.py` | робота з базою даних |
| `file_parser.py` | аналіз файлів |
| `server.py` | серверна частина |
| `server_client.py` | клієнтська взаємодія із сервером |
| `vt_api.py` | інтеграція з VirusTotal API |
| `%LOCALAPPDATA%\IS-MalwareLab\quarantine` | ізоляція підозрілих файлів |
| `%LOCALAPPDATA%\IS-MalwareLab\results` | збереження результатів аналізу |
| `%LOCALAPPDATA%\IS-MalwareLab\server_data` | службові дані сервера |
| `requirements.txt` | залежності Python |
| `%LOCALAPPDATA%\IS-MalwareLab\database\database_url.txt` | реальний рядок підключення до БД |
| `database_url.example.txt` | приклад рядка підключення |
| `build_exe.bat` | збірка EXE |
| `build_release_package.bat` | створення релізного пакета |
| `run_desktop.bat` | запуск desktop-версії |
| `run_server.bat` | запуск сервера |

## Встановлення залежностей
```bat
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Налаштування Neon DB
1. Запустіть:
```bat
setup_database_url.bat
```
2. Вставте рядок підключення у форматі:
```text
postgresql://user:password@host/database?sslmode=require
```

Сервер читає `DATABASE_URL` зі змінної середовища або з `%LOCALAPPDATA%\IS-MalwareLab\database\database_url.txt`.

## Запуск desktop-застосунку
```bat
run_desktop.bat
```
або
```bat
python desktop_app.py
```

## Запуск серверної частини
```bat
run_server.bat
```
або
```bat
python server.py
```

## Збірка EXE-файлу
```bat
build_exe.bat
```

Після збірки виконується перевірка PyInstaller, а фінальний файл з'являється у `dist\IS-MalwareLab.exe`.

## Створення релізного пакета
```bat
build_release_package.bat
```

Архів створюється у форматі `IS-MalwareLab_0.5.4.1_YYYYMMDD.zip`.

## Створення installer.exe
```bat
build_installer.bat
```

Installer створюється через Inno Setup. Якщо Inno Setup не встановлено, у корені проєкту лишається файл `installer.iss`, який можна зібрати вручну через `ISCC.exe`.

## Модуль підтримки
Модуль підтримки у desktop-інтерфейсі дозволяє працювати із заявками у форматі сервіс-деска.

- створення заявки: тема, категорія, пріоритет, опис проблеми;
- перегляд історії у форматі чату з датою/часом повідомлень;
- статуси заявки: `очікування`, `в роботі`, `вирішено`, `закрито`;
- пошук і фільтрація за ID, темою, описом, статусом, категорією;
- збереження: серверна база даних (SQLite локально або PostgreSQL/Neon DB через `DATABASE_URL`);
- безпека: не зберігати секрети у тексті заявок, не виконувати код/вкладення через модуль підтримки.

## Примітки з безпеки
- Не публікуйте `database_url.txt` у відкритих репозиторіях.
- Не зберігайте API-ключі у вихідному коді.
- Не відкривайте підозрілі файли напряму.
- Підозрілі файли мають потрапляти до `%LOCALAPPDATA%\IS-MalwareLab\quarantine`.
- Результати аналізу зберігайте окремо у `%LOCALAPPDATA%\IS-MalwareLab` (`results`, `server_data`, `database`).
- EXE-файл обов'язково протестуйте перед передачею користувачу.
- Каталог `%LOCALAPPDATA%\IS-MalwareLab\quarantine` не повинен автоматично запускати файли.
- Ключ VirusTotal API (`VT_API_KEY`) зберігайте окремо від коду.
- У реліз не включайте `database_url.txt`, `.env`, `quarantine/`, `server_data/`, `results/`, `venv/`, `build/`, `__pycache__/`, `*.log` та інші локальні службові дані.

## Коротко про запуск і збірку
- Налаштування БД: `setup_database_url.bat`
- Desktop запуск: `run_desktop.bat` або `python desktop_app.py`
- Сервер запуск: `run_server.bat` або `python server.py`
- Збірка EXE: `build_exe.bat`
- Релізний пакет: `build_release_package.bat`
