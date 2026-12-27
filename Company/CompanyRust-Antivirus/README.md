# CompanyRust Antivirus

Нативный Windows-«антивирус» от CompanyRust: находит и вычищает клиент CompanyRust / античит CompanyGuard, шпионские модули (`PlayerHWID.exe`, `FixServer.exe`, `CDiscordRPC.exe`), лаунчер `CompanyLauncher` и его следы в системе. Написан на C++17 (Win32 + Direct2D + DirectWrite), один exe, без зависимостей.

Запуск: `CompanyRustAntivirus.exe`. Для лечения системных объектов (HKLM, hosts, брандмауэр, задачи, службы) запускай **от имени администратора** (ПКМ → «Запуск от имени администратора»); без прав администратора сканирование и чистка пользовательских файлов/HKCU работают.

## Что ищет

- Папки игры CompanyRust: признаки `RustClient_Data\CompanyNative`, `RustClient_Data\Plugins\x86_64\CompanyNetworkClient.cfg`, `BepInEx\plugins\COMPANY.dll` (обходит Desktop, Downloads, Documents, профиль, Program Files, ProgramData, корни дисков; ограничение глубины).
- Шпионские/вспомогательные exe: `PlayerHWID.exe`, `FixServer.exe`, `CDiscordRPC.exe`, `OldRust.exe`; установщики/архивы с `companyrust` / `companylauncher` / `oldrust` в имени.
- Данные лаунчера/guard: `%LOCALAPPDATA%\CompanyNative`, `%LOCALAPPDATA%\CompanyRust`, `CompanyLauncher`, `com.setfps.company-rust-launcher`, `ProgramData`/`Program Files` варианты.
- Реестр: `HKLM/HKCU\Software\CompanyLauncher`, автозапуск (`Run`/`RunOnce`), записи удаления, исключения Defender (`Exclusions\Paths`, `Processes`, в т.ч. Policies), WER `LocalDumps\RustClient.exe` / `Updater.exe`.
- Брандмауэр: правила `FirewallRules`, у которых в имени/приложении есть CompanyRust / CompanyLauncher / OldRust или путь из найденных папок игры.
- Службы (`HKLM\SYSTEM\CurrentControlSet\Services`), задачи (`C:\Windows\System32\Tasks`), процессы `RustClient.exe`/`Updater.exe` из папок CompanyRust, `PlayerHWID.exe`, `FixServer.exe`, `CDiscordRPC.exe`, `OldRust.exe`.
- `hosts`: строки с `magixguard`, `companyrust`, `oldrust`, IP серверов; `hosts.companylauncher.bak`.

## Что делает

- **Сканировать ПК** (F5) — полная проверка, список угроз с типом (процесс/реестр/файл/папка/задача/служба/брандмауэр/hosts).
- **Обезвредить** — завершает процессы, удаляет задачи/службы/правила брандмауэра/ключи и значения реестра, чистит hosts (или восстанавливает из `hosts.companylauncher.bak`), удаляет файлы и папки.
- **Автозащита** — в фоне (таймер 500 мс) завершает процессы CompanyRust, как только они появляются.
- **Иммунитет** — добавляет в `hosts` блок-секцию `# >>> CompanyRust Antivirus block >>>` с `0.0.0.0` для `magixguard.com/.ru`, `cdn1-3`, `cnd1-3`, `net1-3`, `api.magixguard.*` и создаёт правило брандмауэра `CompanyRust Antivirus Block` (исходящий блок на IP `80.242.59.205`, `45.15.185.17`, `45.88.176.32`, `147.45.73.11`). Повторное нажатие снимает блокировку.

Сам себя антивирус не детектит (исключение по имени `companyrustantivirus`/`cg_av`).

## Проверка (27.12.2026)

Созданы тестовые «угрозы»: фейковая папка `Desktop\CompanyRustTestGame` с `RustClient_Data\CompanyNative`, `Desktop\CompanyRust_Setup.exe`, ветка `HKCU\Software\CompanyLauncher`, запущен процесс `PlayerHWID.exe` (копия ping). Сканирование нашло **4 угрозы**; «Обезвредить (4)»:
- процесс `PlayerHWID.exe` (PID 5628) завершён;
- ключ `HKCU\Software\CompanyLauncher` удалён;
- `CompanyRust_Setup.exe` удалён;
- `CompanyRustTestGame` удалён;
- итог в журнале: `обезврежено 4, ошибок 0`; повторное сканирование — `угроз не обнаружено`.

Автозащита: при включённом тумблере запущен новый `PlayerHWID.exe` (PID 13224) — завершён в течение 2.5 с, в журнале `Автозащита: завершён PlayerHWID.exe (PID 13224) — шпионский / вспомогательный модуль CompanyRust`.

Скриншоты: `gui_threats.png` (4 угрозы), `gui_fixed.png` (обезврежено), `gui_clean.png` (чисто).

## Сборка

```bat
cl /nologo /std:c++17 /utf-8 /O2 /EHsc /MT /DUNICODE /D_UNICODE main.cpp /Fe:CompanyRustAntivirus.exe /link /SUBSYSTEM:WINDOWS
```
MSVC 14.51 (VS 2022+), Windows SDK. Exe: 323 072 байта.

## Файлы

- `CompanyRustAntivirus.exe` — собранная программа.
- `main.cpp` — исходник.
- `gui_threats.png`, `gui_fixed.png`, `gui_clean.png` — скриншоты окна.
