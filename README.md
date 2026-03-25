# VFS Network Sniffer

Перехватывает ВСЕ сетевые запросы при ручной работе с сайтом VFS Global.
Цель: выяснить, есть ли прямые API для проверки слотов записи на визу.

## Требования

- Java 21+
- Gradle (или используй `gradlew` если есть)

Playwright и Chromium скачиваются автоматически при первой сборке.

## Запуск

### Без прокси (Франция по умолчанию)

```bash
gradle run
```

### С указанием страны

```bash
# Великобритания
gradle run --args="https://visa.vfsglobal.com/rus/en/gbr/login"

# Италия
gradle run --args="https://visa.vfsglobal.com/rus/en/ita/login"
```

### С прокси (рекомендуется)

Cloudflare блокирует подозрительные IP. Используй residential HTTP-прокси:

```bash
# Формат: --proxy host:port:username:password
gradle run --args="--proxy ultra.marsproxies.com:44443:myuser:mypass"

# Страна + прокси
gradle run --args="https://visa.vfsglobal.com/rus/en/fra/login --proxy ultra.marsproxies.com:44443:myuser:mypass"
```

При использовании прокси с аутентификацией программа автоматически создаёт
Chrome-расширение, которое подставляет логин/пароль. Это единственный
надёжный способ работы Chromium с residential HTTP-прокси.

### Из IntelliJ IDEA

1. File -> Open -> выбрать папку `vfs-recon`
2. Run -> Edit Configurations -> Application
   - Main class: `com.vfsrecon.VfsNetworkSniffer`
   - Program arguments: `--proxy host:port:user:pass`
3. Запустить

## Что делать в браузере

1. Пройти Cloudflare (капча)
2. Залогиниться на VFS (email/пароль)
3. Заполнить анкету (город, тип визы, паспортные данные)
4. Дойти до проверки слотов
5. Закрыть браузер — данные сохранятся автоматически

## Результаты

В папке `output/` появятся файлы:

| Файл | Описание |
|------|----------|
| `capture_api_*.json` | **XHR/Fetch запросы (API)** — самый важный файл |
| `capture_slots_*.json` | Запросы со словами slot/appointment/calendar |
| `capture_auth_*.json` | Запросы с Authorization/Cookie |
| `capture_full_*.json` | Полный дамп всех запросов |
| `report_*.txt` | Текстовый отчёт — начинай анализ с него |
| `console_*.txt` | Console-логи браузера |

## Структура проекта

```
vfs-recon/
├── build.gradle.kts
├── settings.gradle.kts
├── src/main/java/com/vfsrecon/
│   ├── VfsNetworkSniffer.java   ← основной класс (сниффер)
│   └── ProxyExtension.java      ← генератор Chrome-расширения для прокси
├── src/main/resources/
│   └── logback.xml
├── output/                       ← результаты (gitignored)
└── README.md
```
