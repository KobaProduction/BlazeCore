# Разработка и проверки

## Toolchain и зависимости

Версия Rust закреплена в [rust-toolchain.toml](../rust-toolchain.toml): 1.99.1, rustfmt и Clippy. Manifest/lock и защищённые git patches сохраняются; Cargo-команды используют --locked. На Windows scripts выбирают explicit native MSVC toolchain независимо от глобального rustup GNU default-host. Инициализация не меняет глобальный default.

Bare cargo/rustc и IDE могут разрешать platform-neutral channel через глобальный GNU default-host и начать отдельный GNU sync. На Windows использовать scripts либо явную форму cargo +1.99.1-x86_64-pc-windows-msvc <команда>. В RustRover выбрать project toolchain <rustup-home>/toolchains/1.99.1-x86_64-pc-windows-msvc/bin; для ARM64 заменить x86_64 на aarch64. Это настройка конкретного проекта, а не изменение global default-host.

Нужны PowerShell 7, Git, rustup и platform C compiler/linker/SDK для native зависимостей. На новом checkout выполнить initialize.ps1 -InstallToolchain; без флага script требует уже установленный toolchain. Выбранные target sysroot и cross linker устанавливаются осознанно отдельно. Наличие rustup target само по себе не гарантирует сборку foreign platform.

Secrets и пользовательская конфигурация находятся вне tracked файлов; .env игнорируется. Приложению не требуется .env для текущего bootstrap, поэтому искусственный template с фиктивными параметрами не добавлен. Upstream examples используют локальные тестовые настройки.

## Локальный цикл

Во время разработки проверять изменённые области и непосредственно затронутое поведение, группировать изменения. Успешные проверки не повторяются без причины. Полный финальный набор выполняется один раз на интегрированной версии перед commit/итоговой передачей; независимые reviewers используют те же evidence.

[initialize.ps1](../downstream/scripts/initialize.ps1) включает локальный [pre-push](../.githooks/pre-push). [verify-push.ps1](../downstream/scripts/verify-push.ps1) проверяет исходящий диапазон и запускает проверки из чистого checkout каждого отправляемого коммита. Провал локальной проверки останавливает пуш.

Для каждого нового коммита Git обновляет служебную копию в `BlazeCore/pre-push/checkout` внутри системного каталога `LocalApplicationData` (в Windows это `%LOCALAPPDATA%`). Копия находится за пределами рабочего дерева, чтобы при проверке локальных зависимостей через `cargo fmt --all` Cargo не подхватил родительский `Cargo.toml`. Перед проверкой скрипт очищает её от результатов предыдущего запуска и сверяет SHA с исходящим коммитом. Файлы без изменений сохраняют свои метки времени, поэтому Cargo может повторно использовать сборки локальных зависимостей. Блокировка защищает копию до завершения всех проверок.

На Windows x64 hook проверяет нативный Rust, документацию, C-заголовок и релизный пакет Windows. Если доступен WSL x64, Linux-проверки, сборки и протокольные наборы идут параллельно с Windows. Для Linux используется отдельная копия в `${XDG_CACHE_HOME:-$HOME/.cache}/blazecore-pre-push/checkout` и собственный каталог Cargo. При параллельном запуске Cargo по умолчанию использует до четырёх заданий сборки в каждой системе. Значение `CARGO_BUILD_JOBS` в соответствующей среде задаёт свой предел. CI и локальный Linux вызывают общие [test-linux.sh](../downstream/scripts/test-linux.sh) и [test-linux-interop.sh](../downstream/scripts/test-linux-interop.sh) с теми же Cargo-фичами и закреплёнными внешними ядрами. Для WSL нужны PowerShell 7, Rust, Git, Go, curl и unzip. Для привилегированных проверок используются `jq`, `iproute2`, `wireguard-tools` и `nftables`. Собранные зависимости и скачанные тестовые ядра кешируются в домашнем каталоге Linux.

В Linux x64 базовые тесты и сборка debug-артефактов идут подряд с фичей `ffi`. Сразу после них запускаются тесты протоколов, затем сборка релизного пакета. Для протокольных наборов задан `CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu`, чтобы Cargo брал зависимости из того же каталога, что и при явном `--target`. Наборы совместимости с другими ядрами идут подряд до перехода на `external-network-tests`. Релизный CLI и тестовые программы требуют отдельных сборок. В журнале для каждого этапа указаны платформа, название, результат и длительность в секундах. При параллельной работе Windows и WSL их длительности перекрываются.

Локальные проверки собирают тестовые программы с `optional-peer-tests` одной командой `cargo test --no-run`. Cargo может компилировать их параллельно в пределах `CARGO_BUILD_JOBS`. После сборки каждый набор запускается со своими фильтрами и внешними ядрами. Хук проверяет, что каждый фильтр выбрал хотя бы один тест. Проверки с разными наборами фич по-прежнему собираются отдельно.

В профиле `release` для локальных сборок и CI используется ThinLTO. При сборке Docker-образа локально и в CI Cargo подбирает число параллельных заданий по количеству логических процессоров, доступных внутри шага сборки. Хук не передаёт в Docker лимит Cargo с хоста. Для машины с небольшим объёмом памяти можно ограничить параллелизм через `--build-arg CARGO_BUILD_JOBS=N`. Доступные процессоры и квоту CPU задаёт среда, в которой работает BuildKit. В Linux локальный лимит по умолчанию равен четырём, при отдельном запуске `test-linux-interop.sh` — двум. Компиляция эталонных Go-программ использует исходное значение `GOMAXPROCS` или два потока. Во время сетевых тестов сами Go-программы по-прежнему запускаются с `GOMAXPROCS=1`.

При доступном Android NDK hook собирает обе JNI-библиотеки и проверяет их экспорты. При доступном Docker Linux x64 он собирает и запускает smoke-проверку образа. BuildKit сохраняет кеши Cargo для registry, Git-зависимостей и скомпилированных пакетов. Кеш сборки разделён по архитектурам образа. Нативные проверки Windows и Linux ARM64 и недоступные локально проверки ядра Linux выполняются в CI. Hook выводит причину, если локальная среда для одного из этих сценариев отсутствует.

Для проверки документации и C-заголовка нужны Node.js из `docs/.node-version`, npm и `cbindgen 0.29.4` в PATH. Android использует `cargo-ndk 4.1.2`, как в GitHub Actions.

Проверка текущего коммита без отправки.

    pwsh -NoProfile -File downstream/scripts/verify-push.ps1

Для целевого прогона штатного набора на текущей платформе.

    pwsh -NoProfile -File downstream/scripts/verify.ps1

[Архитектурная проверка](../downstream/scripts/architecture.ps1) запускается
перед Rust-проверками. Она требует `blazecore-domain` без зависимостей и
разрешает `blazecore-application` только обычные безусловные локальные
зависимости от domain и matching. `blazecore-matching` зависит от локального
domain, `aho-corasick`, `ipnetwork`, `regex` и `regex-automata`.
Gate проверяет направление внутренних зависимостей, точные объявленные
`features` и `uses_default_features` для каждой разрешённой зависимости
и отсутствие собственных features у внутренних crates. Проверка читает
объявления через `cargo metadata --no-deps`. При сборке Cargo объединяет
features общих зависимостей workspace. Например, корневой crate включает
`ipnetwork/serde` для собственных адаптеров.
Gate также проверяет исходники внутренних crates. OS drivers, concrete
runtime/protocol types, включение внешних исходников и неявные обращения к
часам в production отклоняются. `tests.rs` может задавать время и
использовать синхронизацию и task primitives для fake ports. Compiler
проверяет изоляцию crates. [Fixtures](../downstream/scripts/test-architecture.ps1)
проверяют source и dependency guards. Критерии переноса описаны
в [контракте миграции](clean-architecture.md).

Gate проверяет whitespace рабочего дерева, индекса, новых файлов и всего передаваемого диапазона коммитов. Затем запускает `cargo fmt --all -- --check`, `cargo check --workspace --all-targets --all-features --locked`, Clippy с проверкой upstream-исключений и тесты workspace с `--locked --features ffi`.

`cargo test` собирает необходимые для тестов бинарники, включая CLI для `process_contract`. Нативные debug-артефакты с FFI проверяются отдельным этапом через `build.ps1` в pre-push и [GitHub Actions](../.github/workflows/verify.yml). Для ручной сборки CLI или FFI-библиотеки выполните `pwsh -NoProfile -File downstream/scripts/build.ps1`.

Штатный запуск использует до четырёх тестовых потоков, с учётом числа логических процессоров. Для диагностики можно повторить проверку с `verify.ps1 -TestThreads 1`. Скрипт выводит время этапа тестирования, включая компиляцию тестовых целей. Check и Clippy компилируют all-features. Для external/peer/privileged/stress сценариев действуют отдельные команды.

Штатный Rust-набор с `ffi` включает модульные тесты, `process_contract`, `rule_allocation`, `retention_allocation`, `matcher_invariants`, `rule_properties` и doctest. Протокольные тесты с отдельными фичами, внешними ядрами и привилегированным доступом запускаются отдельными этапами.

Тест `tun::device::windows::acceptance::windows_tun_relays_tcp_and_udp_and_removes_its_adapter`
запускается отдельно через `cargo test --lib` с аргументами тестового раннера
`--ignored --exact` и полным именем теста. Нужен PowerShell с правами
администратора. Тест создаёт временный Wintun в тестовой подсети
`192.0.2.200/30`, проверяет TCP и UDP через локальные эхо-серверы и ждёт
удаления интерфейса после остановки стека.

Тест `desktop::windows::tests::managed_capture_installs_and_removes_a_specific_windows_route`
с теми же аргументами и правами проверяет установку и удаление одного хостового
маршрута из диапазона документации `198.51.100.0/24`.

Git pre-push передаёт refs через stdin: проверяются новые commits для каждого ref; удаление ref не добавляет новых commits в range check. CI передаёт BaseRevision из push/PR event; первоначальный/manual запуск использует закреплённую upstream базу. Проверка не сравнивает clean HEAD с ним же как доказательство всего range.

## Ограничения Rust-кода

Все пределы включительные. Проверка охватывает собственные исходники, тесты,
бенчмарки и инструменты. Зависимости в `vendor/` и неизменённые исходники Shoes
с подтверждённым отпечатком исключены.

| Метрика | Максимум | Инструмент |
| --- | ---: | --- |
| Строки файла | 500 | syn |
| Строки тела функции | 20 | syn и Clippy `too_many_lines` |
| Когнитивная сложность | 15 | Clippy `cognitive_complexity` и syn для тестов |
| Цикломатическая сложность | 10 | syn |
| Взвешенная сложность AST | 15 | syn |
| Вложенность | 3 | syn |
| Аргументы | 6 | syn и Clippy `too_many_arguments` |
| Аргументы bool | 1 | syn и Clippy `fn_params_excessive_bools` |
| Сложность типов | 150 | Clippy `type_complexity` |

Для проверки всех метрик запустите `pwsh -NoProfile -File downstream/scripts/complexity.ps1`.
Скрипт входит в `verify.ps1`. Для проверки исходников без сборки ядра
запустите `pwsh -NoProfile -File downstream/scripts/source-metrics.ps1`.
Обе команды возвращают ненулевой код при превышении. В `downstream/artifacts`
файл `source-metrics-<target>.tsv` содержит путь, строку, функцию, метрику,
значение и лимит. После успешной компиляции `complexity-<target>.json` содержит
все сообщения Clippy, а `complexity-owned-<target>.json` содержит только
превышения лимитов в собственном коде. Отчёты syn и Clippy частично
перекрываются, поэтому складывать число строк в них нельзя.

[Анализатор](../downstream/quality/metrics/src/main.rs) читает файлы до раскрытия
макросов, включая неактивные ветви cfg. Для файла учитываются все строки.
Для тела считается диапазон от первой до последней инструкции включительно.
Все функции и методы могут принимать до шести аргументов включительно.
Получатель `self` учитывается во всех методах, включая объявления трейтов
и реализации как собственных, так и внешних трейтов.
Цикломатическая сложность начинается с единицы. Решение добавляют `if`, цикл,
`let … else`, условие ветви `match`, `&&`, `||` и каждая ветвь `match` сверх первой.
Оператор `?` не увеличивает счётчик. Вес AST равен числу решений плюс сумма
глубин внешних управляющих конструкций для каждого `if`, цикла, `match` и
`let … else`. Эти конструкции задают вложенность. Ветви `else if` равноправны.
Замыкания учитываются в родительской функции, локальные функции отдельно.

[Пороги Clippy](../downstream/quality/clippy.toml) загружаются через
`CLIPPY_CONF_DIR`. Для всех пяти метрик Clippy в проекте `--force-warn`
сохраняет сообщения даже при локальном `allow`. Проверка отклоняет новые
превышения, ошибки компиляции, некорректный JSON и отсутствие успешного
`build-finished`. Clippy проверяет активные cfg, а `cognitive_complexity`
пропускает функции с `#[test]`.
Для функций с атрибутом `#[test]` или `#[…::test]` анализатор считает
по одному баллу за `if`, цикл, `match` и `let … else` плюс глубину вложенности
каждой конструкции. Отдельный `else` и каждая непрерывная последовательность
одинаковых логических операторов дают по одному баллу. Каждая платформа
проверяется в своей среде.

## Исходники Shoes

[complexity-baseline.json](../downstream/quality/complexity-baseline.json) содержит fingerprints всех 578 исходных upstream .rs на cce97a2c4c1c3bd0a07807f37a7caf3876c79110. SHA256 считается по UTF-8 bytes с нормализацией CRLF→LF для одинакового checkout Windows/Unix. Исключение complexity относится только к точно неизменённому исходному файлу. Изменение любой его функции снимает все exceptions файла; это сознательно более строгое правило, чем grandfathering отдельных функций. Новый файл не получает exemption, в том числе при совпадении пути только по регистру.

Обычные предупреждения компилятора в проверке проекта считаются ошибками
(`-D warnings`). Для `dead_code`, `unused_imports`, `unused_mut`,
`clippy::io_other_error` и `clippy::needless_update` действует `--force-warn`.
[Список исключений](../downstream/quality/upstream-warnings.json) разрешает
такое предупреждение только при точном совпадении кода, пути, строки, текста
и отпечатка исходного файла Shoes.

Для `unused_variables` действует `-D warnings`. Принудительный режим в этом
случае выдавал ложные предупреждения для временных привязок внутри
`tokio::select!`. Неиспользуемая переменная в исходнике останавливает Clippy
до сравнения с исключениями. В собственных исходниках syn отклоняет ручные
`allow` и `expect` для `unused_variables`, `unused` и `warnings`, включая
вложенные `cfg_attr` и явно записанные атрибуты внутри макросов.
Исторический снимок Windows содержит 285 позиций для шести категорий,
в том числе `unused_variables`. Его данные и процедура снятия сохранены.

Baseline не обновляется verify автоматически. Explicit capture scripts требуют принятую upstream HEAD и неизменённые Rust source/manifest/lock; обновление baseline — отдельный reviewed diff. Общий source manifest не означает, что Linux/macOS diagnostics уже выполнялись: не наблюдавшийся обычный warning там остановит gate.

[test-bootstrap.ps1](../downstream/scripts/test-bootstrap.ps1) проверяет
на изолированных примерах пороги Clippy для когнитивной сложности (15/16),
сложности типов (150/170) и аргументов (6/7 с учётом `self`). Также проверяются
действие `--force-warn` при локальном `allow`, отказ при неиспользуемой переменной,
совпадение отпечатков, обработка новых предупреждений, ошибочных записей JSON,
нескольких позиций и путей Windows. Продуктовые тесты этот скрипт не запускает.

Для адресных Unix-only FFI проверок из Windows исходники можно открыть в WSL.
Cargo использует нативный Linux-кеш из раздела ниже, а не MSVC-кеш или
`target/wsl-linux`. Такая проверка подтверждает только проверенные Unix FFI
сценарии, а не Android/iOS или весь Linux data path.

## CI и артефакты

[CI BlazeCore](../.github/workflows/verify.yml) вызывает тот же verify для Windows и Linux на amd64 и arm64. ExpectedHostTarget сверяет архитектуру с rustc. Успешные запуски на `master` сохраняют кеш скомпилированных зависимостей для каждой цели. Тесты собираются из текущих исходников, а последующая упаковка debug использует тот же `target`. [Проверка документации](../.github/workflows/docs.yml) собирает сайт и проверяет ссылки и примеры. Оба процесса используют `contents: read`.

[Apple CI](../.github/workflows/apple.yml) выполняет [сборку для Apple](../downstream/README.md#сборка-для-apple) отдельно от выпуска. Скрипт проверяет экспортированные символы статических библиотек через LLVM, а CI сверяет файлы с `SHA256SUMS` перед упаковкой.

[Выпуск BlazeCore](../.github/workflows/build.yml) собирает Linux CLI для amd64 и arm64 на Debian 12. Публикация архивов ждёт только сборки Windows, Linux и Android. Сбой публикации образа не блокирует Nightly.

[Сборка OCI](../.github/workflows/docker-publish.yml) получает Linux-архивы из того же запуска. BuildKit подставляет распакованный CLI вместо стадии `build` в Dockerfile. После загрузки образа из GHCR CI сверяет SHA-256 его CLI с файлом из архива. При локальной сборке из исходников и в PR Dockerfile по-прежнему запускает Cargo. Оба образа проходят `check`, проверку проксирования и корректной остановки. При переводе Nightly в Stable используется готовый образ. Если публикация OCI ещё не завершилась, после неё повторите задание Stable OCI. Тег `vX.Y` создаётся после проверки аттестации digest, а `:latest` следует за последним выпуском Stable в GitHub. Для воспроизводимого развёртывания используйте digest OCI-индекса из итогов задачи выпуска.

[build.ps1](../downstream/scripts/build.ps1) поддерживает native или явный desktop target, debug либо -Release. В ignored downstream/artifacts/<target>/<profile> копируются binary/libs, LICENSE, THIRD_PARTY_NOTICES, licenses и SHA256SUMS. Сборка не означает runtime VPN readiness или выпуск.

Обычные debug-сборки и тесты используют `debug = 0` и `incremental = false`.
Для отладки с символами можно задать `CARGO_PROFILE_DEV_DEBUG=1` на время
отдельной сборки. Скрипты используют один актуальный комплект артефактов на
target и профиль. Они сначала собирают файлы и SHA256SUMS во временном слоте,
затем заменяют предыдущий комплект целиком. Устаревшие файлы удаляются вместе
с предыдущим комплектом. Ошибка сборки оставляет последний готовый комплект.

### Единый кеш Cargo

| Среда | Каталог рабочего BlazeCore |
| --- | --- |
| Windows (MSVC, включая cross-build Android из Blazer) | `%LOCALAPPDATA%/KobaProduction/rust-target/v1/blazecore/<версия>-<host-triple>` |
| Linux и WSL | `${XDG_CACHE_HOME:-$HOME/.cache}/kobaproduction/rust-target/v1/blazecore/<версия>-<host-triple>` |

Скрипты сборки и проверок используют эту схему. Cargo внутри каталога отделяет
ABI, профили и несовместимые фичи. Pre-push использует постоянный подкаталог
`pre-push` для чистого checkout, чтобы не подменять готовый бинарник разработки.
Скрипты GitHub Actions сохраняют привычный `target` рабочего checkout.
Назначение готовых артефактов и подписанных пакетов не меняется.

Для ручного запуска из checkout используйте ту же обёртку в Windows и Linux:

    pwsh -NoProfile -File downstream/scripts/cargo-local.ps1 -PrintTargetDir
    pwsh -NoProfile -File downstream/scripts/cargo-local.ps1 build-local --bin blazecore
    pwsh -NoProfile -File downstream/scripts/cargo-local.ps1 test-local --lib

Обёртка добавляет явный native target, если его не передали, чтобы не дублировать
host-сборку с результатами штатных скриптов. Для IDE укажите напечатанный каталог
как `CARGO_TARGET_DIR` проекта и тот же toolchain, `--target`, профиль и features.
Без обёртки или этой переменной обычный Cargo использует свой каталог `target`.

Для ручного переопределения в текущем процессе используйте абсолютный
`CARGO_TARGET_DIR`, либо `BLAZECORE_TARGET_DIR`, который также понимает локальная
сборка ядра из Blazer. `KOBA_RUST_TARGET_ROOT` меняет базовый каталог
`rust-target/v1` обоих проектов, сохраняя разделы по проекту и toolchain.
Не направляйте разные рабочие checkout в один каталог, если им требуются
независимые готовые бинарники: для дополнительного checkout используйте
свой абсолютный `CARGO_TARGET_DIR`. WSL нужен локальный Linux-файловый том,
не DrvFS. Обёртки проверяют минимум 8 GiB свободного места для сборки.
Кеш не очищается автоматически и не является хранилищем готовых артефактов.

`build-local` и `test-local` включают `ffi` и используют обычный профиль
без инкрементальных графов. Для серии мелких правок можно осознанно включить
`CARGO_INCREMENTAL=1` только на текущий процесс; это требует больше места.
`test-local` продолжает проверку других тестовых бинарников после ошибки.

Для полного локального списка падений используйте
`pwsh -NoProfile -File downstream/scripts/test-local-batch.ps1`. Нужен
[Nextest](https://nexte.st/docs/installation/pre-built-binaries/) в `PATH`.
На Windows скрипт также поддерживает локальный
`target/local-tools/nextest/cargo-nextest.exe`. Nextest запускает каждый тест
отдельным процессом и продолжает после сбоев. Полный запуск также выполняет
документационные тесты через Cargo. Оба этапа используют тот же стандартный
профиль и каталог Cargo.

После исправления всех падений передайте их одним фильтром Nextest,
например `-Filter 'test(=первый_тест) | test(=второй_тест)'`. Используйте
полные имена тестов из отчёта. Полный прогон повторяйте после успешной
целевой проверки.

## Проверенные свидетельства bootstrap

- Rust 1.99.1-x86_64-pc-windows-msvc установлен и выбран scripts; global default сохранён.
- PowerShell syntax проверен; eleven targeted fixture cases прошли, включая actual 15 PASS/16 reject.
- Native all-targets/all-features Clippy завершился успешно: 98 unchanged upstream complexity locations и 285 exact ordinary warning locations сопоставлены с baseline; source и Cargo manifest/lock не менялись.
- Реальный git hook run pre-push в дочернем окружении без rustc завершился exit 1; fail-closed доказан без сетевой публикации и без изменения tracked исходников.
- Итоговый реальный hook был запущен один раз после исправления bootstrap whitespace-проверки; pre-Rust попытки до этого не запускали suite. Format/check/Clippy прошли. Впервые выполненные 2302 library tests: 2291 passed, 3 failed, 8 ignored за 430.13s; Cargo exit 101, hook exit 1. Первая cold test compilation заняла 19m18s. После ошибки Cargo не выполнил последующие integration/doc targets; verify не дошёл до build. Повторного полного запуска и отключения упавших тестов нет.
- Отдельный native DEBUG build после failed hook прошёл с exit 0 за 7m13s: Windows amd64 executable, DLL и static library собраны; package содержит LICENSE/THIRD_PARTY_NOTICES/licenses и SHA256SUMS. Его успех не превращает hook в PASS. Release/performance/data-path проверки не выполнялись.
- Удалённый CI настроен, но в этом bootstrap не запускался. Фактическая platform readiness — в [platforms](platforms.md).

### Сбои Windows в исходной проверке bootstrap

| Тест | Фактическая ошибка и техническая оценка |
| --- | --- |
| config::validate::tests::test_recursive_certificate_embedding | serde_yaml SCANNER при разборе quoted scalar, line 5 column 16; panic tests.rs:1457. Fixture вставляет Windows path с backslashes в YAML double-quotes; это объясняет ошибку escaping. |
| ntp::tests::malformed_responses_never_produce_offsets | Case 2 ожидал IncorrectPayload, получил Protocol(Network), tests.rs:247. Oversized UDP datagram отвергается, но категория ошибки Windows отличается; [Winsock recv](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-recv) описывает WSAEMSGSIZE. |
| socks_handler::tests::wildcard_udp_replies_use_control_local_address_through_wrappers | OS 10061 ConnectionRefused на TCP control connect, socks_handler.rs:880, до запуска handler. По исходникам dual-stack fixture ожидает IPv4 через IPv6 listener без настройки Windows IPV6_V6ONLY; это согласуется с [Winsock dual-stack](https://learn.microsoft.com/en-us/windows/win32/winsock/dual-stack-sockets). До проверки SOCKS relay тест не дошёл. |

Эти сбои зафиксированы в исходной проверке bootstrap. Для переносимости
тест сериализует пути сертификатов, SOCKS-проверка явно выбирает режим
IPv6-сокета, а NTP приводит ошибку Winsock при усечении датаграммы к
`IncorrectPayload`. Общие тестовые утилиты используют системное устройство
для сброса вывода curl и отдельные сроки ожидания закрытия слушателя и
TLS-соединения.
