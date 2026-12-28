# BlazeCore

BlazeCore — самостоятельное VPN-ядро на Rust в [KobaProduction/BlazeCore](https://github.com/KobaProduction/BlazeCore). Оно создано на базе [Shoes](https://github.com/cfal/shoes) Алекса Лау, ревизия `cce97a2c4c1c3bd0a07807f37a7caf3876c79110`, версия 0.3.7. Код ядра распространяется по [MIT](../LICENSE).

[Идея и карта требований](../docs/vision.md) описывают систему из ядра и отдельного клиента. В [архитектуре](../docs/architecture.md) описаны границы компонентов, в [платформах](../docs/platforms.md) — проверенные возможности, в [разработке](../docs/development.md) — сборка и локальные проверки.

## Подготовка checkout

Требуются Git, PowerShell 7, rustup и системные средства сборки выбранной платформы. Скрипты используют закреплённый Rust; на Windows явно выбирается MSVC, независимо от глобального GNU default-host. Глобальная toolchain не меняется.

    git clone https://github.com/KobaProduction/BlazeCore.git blazecore
    Set-Location blazecore
    pwsh -NoProfile -File downstream/scripts/initialize.ps1 -InstallToolchain

Инициализация включает tracked pre-push. Во время разработки запускать проверки затронутой области; полный gate перед финальной передачей выполняется один раз через реальный hook. Точные команды, границы тестов и fail-closed поведение описаны в [development](../docs/development.md).

Для сборки native debug-артефактов:

    pwsh -NoProfile -File downstream/scripts/build.ps1

Release-сборка добавляет -Release, явный target — -Target <Rust target>. Необходимые sysroot, SDK и linker должны быть установлены отдельно. Бинарники, библиотеки, лицензии и SHA256SUMS сохраняются в ignored downstream/artifacts/<target>/<profile>/. Это сборочные артефакты; выпуск и deployment требуют отдельной приёмки.

Build не добавляет binary в PATH. Пример проверки локального loopback-config построенным Windows amd64 debug binary из корня checkout:

    .\downstream\artifacts\x86_64-pc-windows-msvc\debug\blazecore.exe check examples/quickstart_socks.json

После успешной валидации тот же binary запускается с examples/quickstart_socks.json без подкоманды check; для других targets используется соответствующий путь artifacts. Запуск proxy не доказывает VPN Connected и не настраивает системный туннель. Фактическая готовность платформы указана в [platforms](../docs/platforms.md).

## Сборка для Apple

Нужны Mac с Xcode, PowerShell 7 и rustup. Из корня BlazeCore установите
инструменты и соберите статическую библиотеку Packet Tunnel для iPhone.

```sh
rustup toolchain install 1.99.1 --profile minimal --component llvm-tools
rustup target add --toolchain 1.99.1 aarch64-apple-ios
pwsh -NoProfile -File downstream/scripts/build.ps1 -Target aarch64-apple-ios -Release
```

Для симулятора выберите `aarch64-apple-ios-sim` на Apple Silicon или
`x86_64-apple-ios` на Intel в обеих командах с target. Для macOS используйте
`aarch64-apple-darwin` либо `x86_64-apple-darwin`. Сборка macOS также создаёт CLI.
В `downstream/artifacts/<target>/release` находятся `libblazecore.a`,
`blazecore.h`, лицензии и `SHA256SUMS`. Сборщик сверяет символы библиотеки
с заголовком через LLVM. Проверку самого контракта можно запустить на любой
платформе через `pwsh -NoProfile -File downstream/scripts/test-apple-abi.ps1`.

[Apple CI](../.github/workflows/apple.yml) запускается при push в `master`,
для pull request в эту ветку и вручную. Для каждой из пяти целей GitHub Actions
хранит архив `blazecore-<target>.tar.gz` семь дней. Распакуйте его через `tar -xzf`,
чтобы сохранить права на запуск CLI. Архивы Apple доступны в соответствующем
запуске Actions отдельно от Nightly и Stable.

Приложение и расширение подписывает Blazer. Статус сетевых проверок
приведён в [контракте платформ](../docs/platforms.md).

## Релизы GitHub

В [RELEASE-VERSION](../RELEASE-VERSION) задаётся целое X. При push в `master`
[workflow выпуска](../.github/workflows/build.yml) получает Y из `github.run_number`
и публикует Nightly с тегом `vX.Y`. Номера могут иметь пропуски. Повторный запуск
того же run сохраняет номер. После проверки нового выпуска удаляются предыдущие
Nightly с их тегами. Для долгосрочной зависимости закрепляйте Stable.

Чтобы зафиксировать Nightly, продвиньте `stable` до того же коммита без merge-коммита.
GitHub снимает признак prerelease у существующего выпуска. Тег, архивы и версия
сохраняются. Образ OCI получает тег той же версии без пересборки. При отсутствии
готового выпуска для коммита продвижение завершится ошибкой.

Архивы `blazecore-<платформа>-<архитектура>` содержат файлы в корне.
Выпуск содержит шесть архивов. Windows (ZIP) и Linux (tar.gz) для amd64 и arm64
содержат только CLI. Android ZIP для arm64 и armv7 содержит `libblazecore.so`.
Тексты лицензий
встроены в бинарные файлы и доступны в CLI через `--licenses`. Для проверки
целостности используйте digest вложения GitHub и аттестацию сборки.