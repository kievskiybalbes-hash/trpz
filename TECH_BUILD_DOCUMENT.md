# Технологія збірки версії програмного забезпечення IS-MalwareLab

## 1. Загальні відомості
IS-MalwareLab — навчальна інформаційна система для аналізу шкідливого програмного забезпечення (ШПЗ). Проєкт реалізовано на Python з desktop-інтерфейсом на Tkinter, серверною частиною, інтеграцією VirusTotal API, підтримкою PostgreSQL/Neon DB та локального SQLite-режиму. Власник продукту: ТОВ «CyberTech Solutions».

## 2. Цілі документа
- Зафіксувати єдиний процес запуску, збірки та релізу.
- Описати вимоги до середовища та конфігурації.
- Уніфікувати роботу з версіями, BAT-скриптами та релізним пакетом.

## 3. Область застосування
Документ застосовується для розробників, тестувальників та викладачів/студентів, які:
- запускають IS-MalwareLab локально;
- підключають систему до Neon/PostgreSQL;
- збирають EXE через PyInstaller;
- формують пакет для передачі користувачам.

## 4. Схема нумерації версій
У проєкті використовується формат `MAJOR.MINOR.PATCH.BUILD`.

Поточна версія у `version.py`:
- `APP_VERSION = "0.5.4.1"`
- `APP_STAGE = "release"`

## 5. Стадії розробки
- `dev` — активна розробка та швидкі ітерації.
- `test` — перевірка сценаріїв запуску/аналізу/збірки.
- `release` — стабілізована версія для передачі.

## 6. Місце зберігання версії в проєкті
Централізоване зберігання версії: `version.py`.

Ключові константи:
- `APP_NAME`
- `APP_VERSION`
- `APP_STAGE`
- `VERSION_MAJOR`, `VERSION_MINOR`, `VERSION_PATCH`, `VERSION_BUILD`

## 7. Передумови збірки
- Windows-середовище з доступом до PowerShell і BAT.
- Встановлений Python (рекомендовано 3.10+).
- Наявні залежності з `requirements.txt`.
- За потреби: налаштований `DATABASE_URL` для Neon/PostgreSQL.

## 8. Програмне забезпечення
- Python
- pip
- PyInstaller
- Inno Setup
- requests
- tkinterdnd2
- psycopg2-binary (для PostgreSQL)
- Windows BAT-скрипти

## 9. Основні файли проєкту
| Файл / каталог | Призначення |
|---|---|
| `main.py` | основна точка входу для CLI-аналізу файла |
| `desktop_app.py` | запуск desktop-версії з вбудованим сервером |
| `gui.py` | тонка точка входу GUI (логіка — у пакеті `desktop_gui/`) |
| `database.py` | локальна БД для модуля аналізу/результатів |
| `file_parser.py` | аналіз файлів і формування оцінки ризику |
| `server.py` | тонка точка входу сервера (логіка — у пакеті `backend/`) |
| `server_client.py` | клієнтська взаємодія із сервером |
| `vt_api.py` | інтеграція з VirusTotal API |
| `%LOCALAPPDATA%\IS-MalwareLab\quarantine` | ізоляція підозрілих файлів |
| `%LOCALAPPDATA%\IS-MalwareLab\results` | збереження результатів аналізу |
| `%LOCALAPPDATA%\IS-MalwareLab\server_data` | службові дані сервера (локальна SQLite БД) |
| `%LOCALAPPDATA%\IS-MalwareLab\.env` | реальний рядок підключення до БД (`DATABASE_URL=...`) |
| `requirements.txt` | залежності Python |
| `.env.example` | приклад файлу з рядком підключення |
| `build_exe.bat` | збірка EXE |
| `build_release_package.bat` | створення релізного пакета |
| `run_desktop.bat` | запуск desktop-версії |
| `run_server.bat` | запуск сервера |

## 10. Змінні та конфігураційні файли
- `DATABASE_URL` (змінна середовища, найвищий пріоритет):
  - формат: `postgresql://user:password@host/database?sslmode=require`
- `%LOCALAPPDATA%\IS-MalwareLab\.env`:
  - персональний файл конфігурації у форматі `DATABASE_URL=...`;
  - зчитується через `python-dotenv`, лише якщо `DATABASE_URL` ще не задано в
    системному середовищі (реальна змінна середовища завжди має пріоритет).
- `.env.example`:
  - шаблон без реальних секретів.
- Застарілий `database_url.txt` (файл поруч зі скриптом/EXE) **більше не
  зчитується** — це джерело було навмисно прибрано, оскільки дозволяло
  випадково підключитися до чужої/production бази з локального запуску. Якщо
  такий файл знайдено, застосунок лише пише попередження в лог і ігнорує
  його вміст.
- `VT_API_KEY`:
  - ключ VirusTotal API, задається окремо від коду.

## 11. Процес запуску застосунку
1. Створити/активувати віртуальне середовище.
2. Встановити залежності.
3. Налаштувати БД (опційно через `setup_database_url.bat`).
4. Запустити desktop або серверний режим.

Команди:
```bat
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
run_desktop.bat
```

Альтернатива:
```bat
python desktop_app.py
```

### Робочі каталоги під час виконання
Застосунок під час виконання записує робочі дані лише у `%LOCALAPPDATA%\IS-MalwareLab`:
- `server_data`;
- `quarantine`;
- `results`;
- `logs`;
- `database`.

Папка встановлення (зокрема `Program Files`) не використовується для запису робочих файлів, тому запуск не потребує прав адміністратора.

## 12. Процес збірки EXE-файлу
Збірка виконується через PyInstaller та `.spec`-файл. Фінальний файл називається `IS-MalwareLab.exe`.

Команда:
```bat
build_exe.bat
```

Результат: EXE у каталозі `dist\IS-MalwareLab.exe`.

У збірку не включаються локальні секрети та службові каталоги, зокрема:
- `database_url.txt`
- `.env`
- `quarantine/`
- `server_data/`
- `results/`
- `venv/`
- `build/`
- `__pycache__/`

## 13. Формування installer.exe
Installer створюється через Inno Setup.

Команда:
```bat
build_installer.bat
```

Результат: `release\IS-MalwareLab_Setup_0.5.4.1.exe` або `release\IS-MalwareLab_Setup.exe`.

Якщо Inno Setup не встановлено, використовується файл `installer.iss`, який можна зібрати вручну через `ISCC.exe`.

Installer:
- встановлює застосунок у `Program Files` або в іншу папку, обрану користувачем;
- створює ярлик на робочому столі;
- створює ярлик у меню Пуск;
- запускає `IS-MalwareLab.exe` після інсталяції;
- показує назву `IS-MalwareLab`;
- показує компанію `ТОВ «CyberTech Solutions»`;
- використовує версію `0.5.4.1`.

## 14. Формування релізного пакета
Команда:
```bat
build_release_package.bat
```

Скрипт:
- викликає збірку EXE;
- готує staging-папку `release/package`;
- додає `IS-MalwareLab.exe`;
- додає `IS-MalwareLab_Setup.exe`, якщо він уже створений;
- додає `README.md`, `TECH_BUILD_DOCUMENT.md`, `CHANGELOG.md`, `database_url.example.txt`;
- створює архів `release/IS-MalwareLab_0.5.4.1_YYYYMMDD.zip`;
- не включає `dist/` як папку, `.git`, `build/`, `venv/`, `database_url.txt`, `.env`, `quarantine/`, `server_data/`, `results/`, `__pycache__/`, `*.log` та тестові зразки шкідливого ПЗ.

## 15. Структура проєкту
Використовуються основні каталоги:
- `%LOCALAPPDATA%\IS-MalwareLab\quarantine` — карантин;
- `%LOCALAPPDATA%\IS-MalwareLab\results` — результати аналізу;
- `%LOCALAPPDATA%\IS-MalwareLab\server_data` — дані сервера;
- `build/`, `dist/`, `release/` — артефакти збірки.

## 16. Відображення версії у програмі
Версія береться централізовано з `version.py`.

У GUI заголовок вікна відображає:
- `IS-MalwareLab — Версія: 0.5.4 (build 1)`

У вікні "Про програму" відображаються:
- `IS-MalwareLab`
- `ТОВ «CyberTech Solutions»`
- `Версія: 0.5.4 (build 1)`

## 17. Git та обмін модулями
- Робота ведеться через гілки та pull/merge-процес.
- Важливі конфіденційні файли і збіркові артефакти виключаються через `.gitignore`.
- Для передачі готової версії використовується `release/IS-MalwareLab.zip` та loader.

## 18. Правила безпеки
- Не завантажувати `database_url.txt` у відкритий репозиторій.
- Не зберігати API-ключі у коді.
- Не відкривати підозрілі файли напряму.
- Підозрілі файли переміщуються або копіюються до `%LOCALAPPDATA%\IS-MalwareLab\quarantine`.
- Результати аналізу зберігаються окремо у `%LOCALAPPDATA%\IS-MalwareLab`.
- EXE-файл потрібно тестувати перед передачею користувачу.
- Каталог `%LOCALAPPDATA%\IS-MalwareLab\quarantine` не повинен автоматично запускати файли.
- VirusTotal API ключ має зберігатися окремо від коду (через змінні середовища/захищені конфіги).

Релізні пакети не повинні містити секрети або локальні робочі дані.

## 19. Висновок
IS-MalwareLab має уніфікований процес версіонування, запуску, збірки та релізу. Комбінація Python, PyInstaller, BAT-автоматизації, серверної архітектури, зберігання робочих даних у `%LOCALAPPDATA%\IS-MalwareLab` та підтримки PostgreSQL/Neon DB забезпечує придатний для навчальних задач цикл постачання програмного забезпечення.
