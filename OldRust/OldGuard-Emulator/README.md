# oldguard_emu — эмулятор античита OldGuard (OldRust) + обход бана по HWID

Коротко: `OldRust.exe` (лаунчер) не запускается. Игра стартует напрямую, а в
приостановленный `RustClient.exe` **до старта игры** делается manual map
`hwid_spoof.dll`, которая подменяет HWID-поверхность процесса на «чистый»
профиль. OldGuard native/core при этом не загружаются вообще.

## Файлы

- `OldGuardEmu.exe` — GUI: состояние эмулятора, что он делает, реальный HWID
  против подменённого, кнопки «Запустить игру / Остановить / Новый HWID /
  Mock-сервер / Открыть папку / Папка игры…», журнал.
- `og_inject.exe` — manual mapper (x64): читает DLL, применяет релокации,
  резолвит импорты, вызывает `DllMainCRTStartup` удалённым потоком, стирает PE
  заголовок. Модуль не попадает в PEB loader lists (Toolhelp/EnumProcessModules
  его не видят).
- `hwid_spoof.dll` — хук HWID + блокировка GDI-захвата экрана (`/MT`, 16 хуков
  через MinHook), исходник `hwid_spoof\hwid_spoof.cpp`.
- `hwid_profile.h` — общая модель профиля + INI (используют GUI и DLL).
- `oldguard_stub.dll` — заглушка «native OldGuard» (`InitFromBytes` / `OldGuardBridge_InitFromBytes` /
  `GetLastErrorMessageW` / `OldGuardBridgeMagic` → S_OK, проверок нет),
  исходник `stub_native\oldguard_stub.cpp`; копия лежит в корне и в `stub_native\`.
- `mock_server.py` — HTTP-эмулятор бэкенда лаунчера/OldGuard (auth, loader,
  manifest, news, health); логирует запросы, отдаёт dummy-токены и payload'ы
  из `payloads/`.
- `mini_launcher.py` — минимальный запуск `RustClient.exe` без лаунчера.
- `og_catch.exe` + `og_capture.dll` + `og_capture_dll.cpp` — перехват настоящего
  OldGuard: `og_catch.exe` ждёт `OldRust.exe`, вмапливает в лаунчер
  `og_capture.dll` (хуки `VirtualAllocEx`, `WriteProcessMemory`,
  `VirtualProtectEx`, `CreateRemoteThread[Ex]`) и сохраняет всё, что лаунчер
  пишет в `RustClient.exe` (native-образ + core-блоб), в
  `%LOCALAPPDATA%\OldGuardEmu\capture\capture.log` + `writes.bin`.
  `og_inject.exe` принимает `--event=NAME` (имя события готовности).
- `hwid_probe.exe` + `hwid_probe.cpp` — диагностика: печатает HWID, который
  видит процесс (MachineGuid тремя путями, volume serial, SMBIOS, MAC, disk
  serial, ComputerName, HwProfileGuid). `--delay ms` — чтобы успеть внедрить DLL.
- `third_party\minhook` — исходники MinHook.

## Выбор папки игры

- Кнопка **«Папка игры…»** в GUI открывает штатный диалог выбора папки Windows.
  Принимается только папка, в которой есть `RustClient.exe`; выбранный путь
  пишется в `%LOCALAPPDATA%\OldGuardEmu\settings.ini` (`[emulator] game_dir=...`)
  и сразу обновляет статус «Игра: ... — найден».
- При старте `OldGuardEmu.exe` папка определяется так: сохранённая в `settings.ini`
  (если там есть `RustClient.exe`) → путь из `%APPDATA%\com.oldproject.oldrust-launcher\game-directory.json`
  → путь запущенного `RustClient.exe` (автоматически подхватывается и сохраняется)
  → запасной `Documents\old\OldRust`.
- Если папка не найдена, эмулятор всё равно открывается — выбери её кнопкой
  «Папка игры…», после этого можно жать «Запустить игру».

## Что подменяет hwid_spoof.dll (16 хуков)

| Область | API / данные | Что отдаётся |
|---|---|---|
| Реестр | `RegQueryValueExW`, `RegGetValueW`, `ntdll!NtQueryValueKey` | `MachineGuid`, `HwProfileGuid`, `MachineId`, `SystemSerialNumber`, `BaseBoardSerialNumber`, `ChassisSerialNumber` |
| Тома | `GetVolumeInformationW`, `GetVolumeInformationByHandleW` | 8-hex серийник тома |
| SMBIOS | `GetSystemFirmwareTable('RSMB')` | **реальная таблица патчится на месте**: Type 1 UUID + System Serial, Type 2 Baseboard Serial, Type 3 Chassis Serial, Type 4 CPU Serial, Type 17 RAM Serial; остальные структуры (BIOS, CPU, и т.д.) остаются реальными |
| Имя/профиль | `GetComputerNameW`, `GetComputerNameExW`, `GetCurrentHwProfileW` | `DESKTOP-XXXXXXX`, GUID профиля |
| Сеть | `GetAdaptersInfo`, `GetAdaptersAddresses`, `GetIfTable`, `GetIfEntry` | локально-администрируемый MAC |
| Диски | `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY → StorageDeviceProperty)` | серийник в `STORAGE_DEVICE_DESCRIPTOR` |
| Захват экрана | `BitBlt`, `StretchBlt` (gdi32) | если источник — display/window DC (`WindowFromDC(src) != NULL`), в dest кладётся чёрный кадр (`PatBlt BLACKNESS`) и возвращается TRUE; попытка пишется в лог с `caller` (имя модуля или `unbacked/private`) |

Сети/телеметрии у DLL нет; лог — `%LOCALAPPDATA%\OldGuardEmu\hwid_spoof.log`.

## Как работает обход бана

1. Серверный бан по устройству привязан к HWID-отпечатку, который native
   OldGuard собирает в процессе игры и отправляет в сессию/телеметрию.
2. Лаунчер обойдён (`RustClient.exe` запускается напрямую): OAuth, серверная
   сессия `/api/loader/session-*` и загрузка native/core не выполняются.
3. В игру до старта замаплен `hwid_spoof.dll`: любой запрос HWID внутри
   процесса получает значения из `hwid_profile.ini`, а не реальные. Сервер
   видит новый «чистый» ПК, старый бан не совпадает.
4. «Новый HWID» генерирует полностью новый профиль (все поля), применяется со
   следующего запуска игры.
5. Что **не** подменяется: аккаунт и IP. Если бан по аккаунту/IP — это не
   лечится HWID-спуфом.

Профиль: `%LOCALAPPDATA%\OldGuardEmu\hwid_profile.ini` (можно переопределить
env `OLDGUARD_EMU_PROFILE`). Один профиль = один стабильный «чистый» ПК;
если его забанят — «Новый HWID».

## Что проверено

- `hwid_probe.exe` до инъекции — реальные значения.
- Manual map в **приостановленный** процесс (как делает GUI) + ResumeThread:
  `og_inject exit=0`, событие готовности `Local\OldGuardEmuHwidReady`,
  `hooks installed: ok=16 fail=0`; probe показал подменённые MachineGuid (все
  три пути), volume serial, ComputerName, HwProfileGuid, SMBIOS UUID/серийники,
  MAC (оба API), disk serial.
- GDI-захват (`GetDC(NULL)` → `CreateCompatibleDC` → `BitBlt`/`StretchBlt`):
  без хука probe видит реальные пиксели (`nonblack=9/9`), с хуком оба вызова
  возвращают TRUE, но кадр чёрный (`nonblack=0/9`), в логе:
  `BitBlt from display DC blocked #1 ... caller=... (hwid_probe.exe)`.
- `og_capture.dll` (тест на `capture_test.exe`): `HOOKS ok=5 fail=0`,
  события `ALLOC/WRITE/PROTECT` записаны в `capture.log`, буфер — в `writes.bin`.

## Как достать настоящий OldGuard (native + core)

Серверный `[3.2] Could not verify your anti-cheat connection` — это проверка
сервера, ждущая подтверждения от native OldGuard, который лаунчер
manual-map-ит в `RustClient.exe` и инициализирует `InitFromBytes(core_ptr, core_len)`.
Ни аргументов, ни env, ни файлов с токеном лаунчер в игру не передаёт —
payload'ы живут только в памяти.

Порядок (нужен один запуск лаунчера под своим Steam-логином):
1. Закрыть игру. Запустить `og_catch.exe` (окно оставить открытым) — он ждёт `OldRust.exe`.
2. Запустить `OldRust.exe`, войти, нажать «Играть».
3. `og_catch.exe` покажет `capture hooks are ACTIVE`, затем события `ALLOC/WRITE/THREAD`.
4. Файлы окажутся в `%LOCALAPPDATA%\OldGuardEmu\capture\` (`capture.log`, `writes.bin`) —
   по ним собираются `OldGuard.Bridge.dll` (native PE) и `OldGuard.core.bin`.
- Повторный запуск: профиль загружается (`loaded`), значения стабильны.

## Ограничения

- **WMI** (`Win32_ComputerSystemProduct`, `Win32_BIOS`, `Win32_DiskDrive` и
  т.п.) выполняется в отдельном процессе `WmiPrvSE.exe` — usermode-хуки в игре
  его не перехватывают. Покрытие добавляется, если реверс native покажет WMI.
- Прямые syscall'ы (не через ntdll) и kernel-драйвер не покрываются.
- Из GDI блокируются вызовы через экспорты `gdi32!BitBlt` / `gdi32!StretchBlt`;
  прямой вызов `NtGdiBitBlt`/`win32u` или DXGI Desktop Duplication/WGC эти хуки
  не перехватывают (от DXGI/WGC наш оверлей закрыт `WDA_EXCLUDEFROMCAPTURE`).
- `DISK`/`RAM`/`CPU` серийники в GUI не читаются (реальные), но в процессе игры
  подменяются (`DeviceIoControl` / SMBIOS).
- Настоящий native/core OldGuard не получен: без токена сервер отдаёт 64 КБ
  случайных байт с совпадающим `X-Oldguard-Sha256` (приманка); авторизация —
  `Authorization: OldGuardBearer <token>`, токен выдаётся после OAuth-логина
  лаунчера. `GET /health` открыт. `RustClient.exe` на ПК ltn не запускался —
  инъекция проверена на `hwid_probe.exe`.

## Быстрый старт

1. `OldGuardEmu.exe` → «Запустить игру (обход лаунчера + HWID)».
2. Игра стартует без `OldRust.exe`, OldGuard и OAuth; HWID уже подменён.
3. Забанят профиль — «Новый HWID» и снова запуск.
4. Mock-сервер — кнопка вкл/выкл (`http://127.0.0.1:8787`), для протокола/отладки.

## Сборка

```bat
:: hwid_spoof.dll (MinHook + static CRT)
cl /std:c++17 /utf-8 /MT /O2 /LD /EHsc /DWIN32_LEAN_AND_MEAN /D_WIN32_WINNT=0x0A00 ^
   hwid_spoof\hwid_spoof.cpp third_party\minhook\src\buffer.c third_party\minhook\src\hook.c ^
   third_party\minhook\src\trampoline.c third_party\minhook\src\hde\hde32.c third_party\minhook\src\hde\hde64.c ^
   /I . /I third_party\minhook\include /I third_party\minhook\src /Fe:hwid_spoof.dll ^
   /link advapi32.lib bcrypt.lib iphlpapi.lib
:: og_inject.exe / hwid_probe.exe / OldGuardEmu.exe
cl /std:c++17 /utf-8 /MT /O2 /EHsc /D_WIN32_WINNT=0x0A00 og_inject.cpp /I . /Fe:og_inject.exe
cl /std:c++17 /utf-8 /MT /O2 /EHsc /D_WIN32_WINNT=0x0A00 hwid_probe.cpp /I . /Fe:hwid_probe.exe ^
   /link advapi32.lib iphlpapi.lib ws2_32.lib bcrypt.lib
cl /std:c++17 /utf-8 /MT /O2 /EHsc /DUNICODE /D_UNICODE emulator_gui.cpp /I . /Fe:OldGuardEmu.exe ^
   /link user32.lib gdi32.lib advapi32.lib iphlpapi.lib ws2_32.lib shell32.lib ole32.lib /SUBSYSTEM:WINDOWS
```
