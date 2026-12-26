# Terbax: portfolio materials

## Short description

**Terbax** is a light SSH client for desktop and phone, written in Rust. Terminal, SFTP, keys and tunnels in one app, with no account and no cloud.

## Full description

**Terbax** is an SSH client for Windows, Linux and Android. It covers everyday work with servers: a tabbed terminal, an SFTP file manager, SSH keys, port forwarding and saved commands. There is no sign-up, and your data stays on your device.

**Features**

- xterm-256color terminal: tabs, scrollback search, mouse support in `htop`, `tmux` and `vim`, and automatic reconnection after a lost connection.
- Two-pane SFTP: drag and drop, permissions and a transfer queue. It reuses the open SSH session.
- Local, remote and SOCKS5 port forwarding, and chains of up to 4 jump hosts.
- Groups, favourites, tags and server import from `~/.ssh/config`.
- Encrypted backup in a single file, with a preview before you restore.

**Security**

- Private keys are kept in the system store: Windows Credential Manager, Secret Service or Android Keystore. If there is none, Terbax creates its own vault, encrypted with XChaCha20-Poly1305 and Argon2id.
- Every server's key is checked. If it has changed, the connection is blocked.
- Updates are verified by signature and SHA-256.

**How it is built**

The project is split into independent Rust modules: SSH, SFTP, terminal emulator, keys, storage and backup. The logic is separate from the interface, so the desktop and Android apps share one core.

**Stack:** Rust, Slint, Tokio, russh, SQLite, Kotlin (Android), GitHub Actions.

**Link:** https://github.com/baxtiyorovdev/Terbax

## Screenshots

### 1. Dashboard (`01-dashboard.png`)

**Short:** All servers and active sessions on one screen.

**Full:** An overview of servers, groups, keys and open sessions. Connect to a recent or favourite server from here, or type an address in the quick connect bar.

### 2. Terminal (`02-terminal.png`)

**Short:** A full terminal with tabs, `tmux` and `htop`.

**Full:** Three SSH sessions in tabs; the active one runs `tmux` with `htop` and a Git history. Session details, font settings and saved commands are on the right.

### 3. SFTP (`03-sftp.png`)

**Short:** Local and server files side by side, with a transfer queue.

**Full:** The local folder is on the left and the server folder is on the right. Drag files between the panes and follow progress and speed below. There is no second login, because SFTP uses the open SSH session.

### 4. Port forwarding (`04-forwarding.png`)

**Short:** SSH tunnels without long commands.

**Full:** Local, remote and SOCKS5 rules are saved for each server and can start when you connect. Active tunnels show their connections and traffic.

### 5. Snippets (`05-snippets.png`)

**Short:** Run frequent commands in one click.

**Full:** A command library with categories and search. A command goes straight to the active terminal, and destructive ones ask for confirmation first.

### 6. Mobile (`06-mobile.png`)

**Short:** The same servers, terminal and files on your phone.

**Full:** The Android app's touch interface: a server list, a terminal with an `Esc`, `Tab` and `Ctrl` key bar, and a file manager. It runs on the same Rust core as the desktop app.
