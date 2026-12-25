# CompanyGuard Emulator (CompanyRust v2)

Нативный Windows-эмулятор античита CompanyGuard (release c1409) для CompanyRust: подмена скриншота, который guard отправляет серверу.
C++17 + Win32 + Direct2D 1.1 + DirectWrite + WIC, без .NET и сторонних библиотек.

Запуск: `CompanyEmu.exe`. Сборка: `build.bat` (MSVC 14.51+, Windows SDK).

## Возможности

- **Выбор папки игры.** Кнопка «Папка игры…» открывает штатный диалог выбора папки; путь сохраняется в `%LOCALAPPDATA%\CompanyEmu\settings.ini`. Требуется папка с `RustClient.exe` (и `RustClient_Data\CompanyNative\logs\attest.log`). Если RustClient уже запущен, папка определяется автоматически по его пути.
- **Запуск игры без лаунчера.** «Запустить игру» пишет `RustClient_Data\CompanyNative\config\launcher_session.json`, запускает `RustClient.exe --company-session=… --company-telemetry=false`, затем подхватывает PID и базовые адреса guard из `attest.log`.
- **Выбор скриншота.** «Выбрать скрин…» — нативный `IFileOpenDialog` (PNG/JPEG/BMP/GIF/TIFF), превью в окне; «Снять экран» — снимок текущего монитора в `%LOCALAPPDATA%\CompanyEmu\captures`.
- **Отправка сейчас.** Кнопка дергает штатный мост `CompanyNative+0x5c230` → `MG_RequestServerScreenCapture`; guard отыгрывает последний селф-шот (replay) уже с выбранным кадром.
- **Постоянная подмена.** При включённом тумблере «Подмена» раз в ~200 мс проверяется буфер последнего селф-шота guard; после пересъёмок кадр переустанавливается, метки свежести обновляются.
- **HWID-профиль (β, экспериментально).** Тумблер в блоке «Эмуляция»: запуск `RustClient.exe` приостановленным + manual-map `vendor\cg_hwid_spoof.dll` через `vendor\og_inject.exe`, затем resume. Профиль «другого ПК» (`%LOCALAPPDATA%\CompanyEmu\hwid_profile.ini`) генерируется автоматически при первом использовании; удалите файл, чтобы получить новую личность.

## Как устроена подмена скриншота (data-only)

Код guard не патчится, DLL в процесс для подмены скрина не инжектится.

| Смещение в CompanyGuard c1409 | Назначение |
|---|---|
| `+0x312470` | `std::vector<ShotPart>` последнего селф-шота; запись 0x80 байт: JPEG-вектор (`+0x00 begin`, `+0x08 end`, `+0x10 cap`), размеры `+0x18` (w low32, h high32), `std::string`-метка `game`/`overlay` на `+0x20` |
| `+0x319658`, `+0x319660` | метки свежести селф-шота (`GetTickCount64`); `0x82fa0` считает кадр свежим, если возраст ≤ 90 с (`0x15f90`) |
| `+0x63040` | `MG_RequestServerScreenCapture` |
| `+0x860d0` | отправка по guard link (используется для проверки сигнатур сборки) |
| CompanyNative `+0x5c230` | мост `[screenshot] server request accepted` → вызывает `MG_RequestServerScreenCapture`; возвращает `std::string` (пусто = принято, `capture unavailable` = кулдаун 5 с) |

Шаги:
1. Читается вектор `CG+0x312470`, ищется запись с меткой `game`.
2. Выбранная картинка через WIC кропится/масштабируется в размер guard-кадра (1600×900), кодируется в JPEG с подбором качества под ёмкость буфера записи (`cap`), пишется в существующий буфер записи; `end` записи сдвигается.
3. `end` вектора переносится на `begin + 0x80` — остаётся одна часть `game`; старые `overlay`-части не отправляются.
4. `0x319658/0x319660` каждые 200 мс переписываются текущим `GetTickCount64` — guard выбирает replay вместо новой съёмки экрана.
5. На запрос сервера guard сам отыгрывает кадр и подписывает его (`screen-signed`, `link-screen-sig`) — для сервера это валидный пакет guard.

Почему без правки кода: не меняются байты `.text` guard/CompanyNative, нет DLL в PEB и хуков в dxgi/d3d11/WGC; проверки `capture-path-hooked`, `modules/nonSystem/execPrivate`, `module-file-tampered`, `code-patched-pages` не срабатывают. При несовпадении 16-байтных сигнатур (`CG+0x63040`, `CG+0x860d0`, `CN+0x5c230`) приложение не пишет в память.

Граница: если guard очистит/пересоздаст вектор, окно в течение 200 мс вернёт кадр в новый слот; если сервер запросит скрин в момент пустого вектора, guard успеет снять реальный экран (в статусе — «Ожидание селф-шота guard»).

## HWID-профиль (β): подмена фингерпринта

Что выяснено по c1409:
- `hardwareFingerprint` в join-пакете — SHA-256 от строки `CompanyGuard.hwid.v2|fingerprint|<наблюдения>`; считается на месте (функция `CG+0xb10d0` → `0xb4480`, hash `0xb5760`), исходные данные собираются через WinAPI (SMBIOS/GetSystemFirmwareTable, MachineGuid/RegQueryValueExW, GetVolumeInformationW, DeviceIoControl по дискам, GetAdaptersAddresses, имена ПК и т.д.).
- Поэтому подмена возможна только через подмену ответов этих API до момента вычисления фингерпринта (или модификацию кода/хуки).

Что лежит в `vendor/`:
- `cg_hwid_spoof.dll` — форк `hwid_spoof.dll` из OldGuard-эмулятора: MinHook на 13 API (RegQueryValueExW, RegGetValueW, GetComputerNameW/ExW, GetCurrentHwProfileW, GetVolumeInformationW/ByHandleW, GetSystemFirmwareTable, DeviceIoControl, GetAdaptersInfo, GetAdaptersAddresses, GetIfTable, GetIfEntry), подменяет SMBIOS (UUID/серийники), MachineGuid, HwProfileGuid, volume serial, MAC, серийник диска, имя ПК. Хук `ntdll!NtQueryValueKey` и GDI-хуки из старой версии убраны.
- `og_inject.exe` — manual-map загрузчик (PE-заголовок стирается, модуль не попадает в PEB-список).
- Профиль: `%LOCALAPPDATA%\CompanyEmu\hwid_profile.ini` (схема 2, генерируется случайно; можно задать свой путь через env `COMPANY_EMU_HWID_PROFILE`). Удаление файла = новый «ПК».
- Исходники: `vendor_src/hwid_spoof/` (`build` собирает `cg_hwid_spoof.dll`).

Статус проверки:
- На тестовом процессе (notepad.exe): `og_inject exit=0`, `ready event: seen`, `hooks installed: ok=13 fail=0`, профиль сгенерирован — т.е. загрузчик и модуль рабочие.
- С CompanyGuard c1409 в бою **не проверялось**. Guard сканирует память процесса/хуки (`ntdllHooks` в лоадере, `execPrivate`, `signed-module-hook`, `module-file-tampered`), поэтому manual-mapped образ и inline-хуки в kernelbase/advapi32/iphlpapi могут быть замечены. Тумблер по умолчанию выключен; включать на свой риск. Для полноценного скрытого HWID-спуфа нужен обход этих проверок (например, IAT-редирект без inline-хуков в системных модулях или загрузка образа как file-backed image).

## Проверка подмены скрина (live, 25.12.2026)

- `CompanyEmu.exe` подключён к `RustClient.exe` PID 13244; `attest.log`: `companyguard base=00004E72BC450000`, `companynative base=000057F9C4670000`, c1409, сигнатуры OK.
- `clean_ingame_1600x900.jpg` → вектор guard: 1 часть, JPEG 55 858 B (cap 62 455), md5 `840e07993cef25633f6cbae50ff82ac5`.
- Смена скрина через диалог на `alt_gradient.jpg` → буфер перекодирован (md5 `467264c060456c6f94803c9c640e4e16`); «Отправить сейчас» → `Запрос отправлен · guard отыграл выбранный скриншот (replay)`; `native.log` вырос.
- Возврат на `clean_ingame_1600x900.jpg` → снова md5 `840e…`.

## Файлы

- `CompanyEmu.exe` — собранное приложение (274 944 B).
- `main.cpp` — исходник.
- `vendor/` — `cg_hwid_spoof.dll`, `og_inject.exe`.
- `vendor_src/hwid_spoof/` — исходники spoof-модуля и MinHook.
- `screens/gui_v3.png` — скриншот интерфейса; `screens/clean_ingame_1600x900.jpg`, `screens/alt_gradient.jpg` — примеры кадров.

Логи: `%LOCALAPPDATA%\CompanyEmu\companyemu.log`; настройки: `%LOCALAPPDATA%\CompanyEmu\settings.ini`.
