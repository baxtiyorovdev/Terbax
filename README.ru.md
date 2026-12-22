<div align="center">

<img src="website/img/icon-256.png" width="96" height="96" alt="Иконка Terbax">

# Terbax

**Лёгкий SSH-клиент для компьютера и телефона, написанный на Rust.**<br>
Терминал, SFTP, ключи и туннели в одном приложении. Без аккаунта и без облака.

[![CI](https://github.com/baxtiyorovdev/Terbax/actions/workflows/ci.yml/badge.svg)](https://github.com/baxtiyorovdev/Terbax/actions/workflows/ci.yml)
[![Последний релиз](https://img.shields.io/github/v/release/baxtiyorovdev/Terbax?color=F2C94C&label=release)](https://github.com/baxtiyorovdev/Terbax/releases/latest)
[![Лицензия](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-F2C94C)](#лицензия)

[**Скачать**](#скачать) · [Возможности](#возможности) · [Безопасность](#безопасность) · [Сборка](#сборка-из-исходников) · [English](README.md)

<img src="website/img/terminal.webp" alt="Terbax с открытой SSH-сессией: терминал, сведения о сессии и сохранённые команды">

</div>

## Скачать

Возьмите файл для своей системы в [**последнем релизе**](https://github.com/baxtiyorovdev/Terbax/releases/latest).

| Система | Требования | Файл, имя которого заканчивается на |
| --- | --- | --- |
| **Windows** | Windows 10 или 11 | `windows-x64.msi`, для ARM `windows-arm64.msi`. Без установки: `.zip` |
| **macOS** | macOS 12+ | `macos-arm64.dmg` для Apple silicon, `macos-x64.dmg` для Intel |
| **Ubuntu, Debian** | glibc 2.35+ | `linux-amd64.deb` или `linux-arm64.deb` |
| **Другой Linux** | glibc 2.35+ | `linux-x64.AppImage` или `linux-arm64.AppImage`. Есть и `.tar.gz` |
| **Android** | Android 8.0+ | `android.apk` |
| **iOS** | iOS 15+ | `ios-unsigned.ipa`, его нужно подписать самостоятельно |

На Windows, macOS и Linux Terbax при запуске ищет новую версию и предлагает её установить.
Проверить можно и вручную: **Settings → About**.

### Первый запуск

<details>
<summary><b>Windows</b>: предупреждение SmartScreen</summary>

Установщик подписан собственным сертификатом проекта, Windows его пока не знает.
Нажмите **Подробнее**, затем **Выполнить в любом случае**.
</details>

<details>
<summary><b>macOS</b>: приложение заблокировано</summary>

Terbax не проходил нотаризацию Apple. Перенесите его в «Программы», затем откройте
**Системные настройки → Конфиденциальность и безопасность** и нажмите **Всё равно открыть** или выполните:

```sh
xattr -dr com.apple.quarantine /Applications/Terbax.app
```
</details>

<details>
<summary><b>Linux</b>: команды установки</summary>

Выполняйте их в папке со скачанным файлом.

```sh
sudo apt install ./terbax-*-linux-amd64.deb
```

```sh
chmod +x terbax-*.AppImage && ./terbax-*.AppImage
```
</details>

<details>
<summary><b>iOS</b>: установка неподписанного пакета</summary>

Подпишите `.ipa` своим Apple ID через AltStore, Sideloadly или похожую программу.
С бесплатным Apple ID подпись нужно обновлять каждые 7 дней.
</details>

<details>
<summary><b>Проверка скачанного файла</b></summary>

Скачайте из того же релиза `SHA256SUMS.txt`, `SHA256SUMS.txt.asc` и `terbax-release-key.asc`:

```sh
gpg --import terbax-release-key.asc
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
```
</details>

## Возможности

| | |
| --- | --- |
| **Терминал** | Эмуляция xterm-256color, вкладки, история прокрутки, выделение и копирование |
| **Серверы** | Группы, избранное, теги и поиск; импорт из `~/.ssh/config` |
| **SFTP** | Две панели, перетаскивание, права доступа, очередь передачи; работает через открытую SSH-сессию |
| **SSH-ключи** | Создание Ed25519; импорт Ed25519, ECDSA и RSA; экспорт зашифрованных копий |
| **Проброс портов** | Локальный, удалённый и SOCKS5 с сохранением правил; по умолчанию слушает только loopback |
| **Jump-хосты** | Цепочки до 4 узлов с проверкой ключа каждого; `ProxyCommand` на компьютере |
| **Сниппеты** | Сохранённые команды для активного терминала; опасные требуют подтверждения |
| **Профили** | Тайм-аут, keepalive, способ входа, переменные окружения и сжатие для каждого сервера |
| **Бэкап** | Один зашифрованный файл `.sshx`; при восстановлении есть предпросмотр и разбор конфликтов |

Приложения для Android и iOS используют то же SSH-ядро. В них есть сенсорный интерфейс с хостами, группами,
ключами и терминалом, а также импорт и экспорт `.sshx`. Подробнее в [руководстве по мобильным версиям](docs/MOBILE.md).

<table>
<tr>
<td width="50%"><img src="website/img/sftp.webp" alt="SFTP с локальной и удалённой панелями"><br><b>SFTP</b></td>
<td width="50%"><img src="website/img/hosts.webp" alt="Список серверов с группами"><br><b>Серверы</b></td>
</tr>
<tr>
<td><img src="website/img/forwarding.webp" alt="Настройка проброса портов"><br><b>Проброс портов</b></td>
<td><img src="website/img/snippets.webp" alt="Сохранённые команды"><br><b>Сниппеты</b></td>
</tr>
</table>

## Безопасность

- **Приватные ключи не попадают в базу данных.** Они лежат в Диспетчере учётных данных Windows, Связке ключей
  macOS или iOS, Secret Service в Linux или Android Keystore.
- **Открытым текстом секреты не сохраняются.** Если системного хранилища нет, Terbax просит создать своё,
  зашифрованное XChaCha20-Poly1305 с Argon2id.
- **Ключи серверов проверяются.** При первом подключении виден отпечаток, а изменившийся ключ блокирует соединение.
- **Сниппеты и переменные окружения хранятся без шифрования**, поэтому не записывайте в них секреты.

Независимой проверки безопасности ещё не было, она есть в [планах](ROADMAP.md).
Подробности и известные ограничения описаны в [SECURITY.md](SECURITY.md).

## Сборка из исходников

Нужен [Rust](https://rustup.rs/) 1.95 или новее и системные инструменты:

| Система | Что установить |
| --- | --- |
| Windows | Visual Studio Build Tools с компонентом *Desktop development with C++* |
| macOS | `xcode-select --install` |
| Debian, Ubuntu | `sudo apt install build-essential pkg-config libxkbcommon-dev libwayland-dev libfontconfig1-dev libgl-dev` |

```sh
git clone https://github.com/baxtiyorovdev/Terbax.git
cd Terbax
cargo run --release -p terbax-desktop
```

Сборка для Android и iOS описана в [руководстве по мобильным версиям](docs/MOBILE.md).

### Проверка изменений

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

## Структура проекта

```text
apps/
  desktop/        Приложение для компьютера (Slint)
  mobile/         Приложение для Android и iOS (Slint, Gradle, Xcode)
crates/
  app-core/       Логика приложения, не зависит от интерфейса
  ssh-core/       SSH-сессии, проверка ключей серверов, jump-хосты, проброс портов
  sftp-core/      SFTP-клиент и передача файлов
  terminal-core/  Эмулятор терминала
  ssh-keys/       Создание, импорт и экспорт ключей
  storage/        Хранение данных в SQLite
  crypto/         Шифрование и получение ключа из пароля
  platform/       Хранилища секретов, буфер обмена, пути
  backup/         Экспорт и восстановление .sshx
website/          Лендинг
packaging/        Установщики и подпись
```

## Документация

Документы на английском.

- [Архитектура](ARCHITECTURE.md): как связаны модули
- [Безопасность](SECURITY.md): криптография, хранение ключей, ограничения
- [Мобильные версии](docs/MOBILE.md): сборка и установка на Android и iOS
- [Формат бэкапа](docs/BACKUP_FORMAT.md): устройство файла `.sshx`
- [Упаковка](packaging/README.md): установщики и подпись кода
- [Сайт](website/README.md): запуск и публикация лендинга
- [План развития](ROADMAP.md): что сделано и что дальше

## Лицензия

[MIT](LICENSE-MIT) или [Apache 2.0](LICENSE-APACHE), на ваш выбор.

Интерфейс построен на [Slint](https://slint.dev) по лицензии Royalty-free Desktop, Mobile, and Web
Applications License 2.0. Шрифты Inter и JetBrains Mono распространяются по SIL Open Font License 1.1.
См. [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)

Автор: [baxtiyorov.dev](https://baxtiyorov.dev).
