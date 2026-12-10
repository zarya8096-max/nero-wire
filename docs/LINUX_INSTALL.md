# Installing Nero Wire on Linux Desktops & Headless Servers

Nero Wire provides first-class Linux server and desktop packaging for **Ubuntu, Debian, Fedora, RHEL/Rocky/Alma, Arch, and Alpine** on both **`x86_64`** and **`arm64`** (`aarch64`).

---

## Option 1: One-Line Linux Server Installer

```bash
curl -fsSL https://raw.githubusercontent.com/zarya8096-max/nero-wire/main/packaging/linux/install.sh | sudo bash
```

What the installer sets up:
1. Installs `/usr/local/bin/nerowire` (CLI, REST/WS API, MCP server) and `/usr/local/bin/wire-nethelper` (least-privilege `CAP_NET_ADMIN` Linux isolation daemon).
2. Installs the built Web UI bundle (`/usr/local/share/nerowire/web`), all 20 lab templates (`/usr/local/share/nerowire/templates`), and chaos scenarios.
3. Creates a dedicated unprivileged system user `nerowire` and generates `/etc/nerowire/server.env` (`0640`) with a strong random `NEROWIRE_API_TOKEN`.
4. Installs two hardened `systemd` services:
   - `nerowire-server.service` — runs **unprivileged** (`NoNewPrivileges=yes`, `ProtectSystem=strict`, zero root capabilities).
   - `nerowire-nethelper.service` — holds **only** `CAP_NET_ADMIN`, scoped strictly to `nw-*` lab namespaces/veths/bridges/nftables, with automatic orphan reconciliation on start/stop.

Enable and start both services:

```bash
sudo systemctl enable --now nerowire-server nerowire-nethelper
sudo systemctl status nerowire-server nerowire-nethelper
```

---

## Option 2: Native Debian / Ubuntu `.deb` Package

Download the `.deb` release for your architecture (`amd64` or `arm64`) from [GitHub Releases](https://github.com/zarya8096-max/nero-wire/releases):

```bash
sudo apt install ./nerowire_0.2.0_amd64.deb
sudo systemctl enable --now nerowire-server nerowire-nethelper
```

Or build the `.deb` directly from source:

```bash
cd apps/web && npm install && npm run build && cd ../..
cargo build --release -p wire-cli -p wire-nethelper
./packaging/linux/build-deb.sh 0.2.0 amd64 target/release dist
```

---

## Option 3: Docker / Docker Compose (Headless Servers)

```bash
export NEROWIRE_API_TOKEN="$(openssl rand -hex 24)"
docker compose -f packaging/docker-compose.yml up -d
```

---

## Exposing Safely on a Remote Linux Server

By default, `nerowire-server.service` binds strictly to `127.0.0.1:7878`.
- **Recommended (Zero Exposure)**: Forward over SSH tunnel:
  ```bash
  ssh -L 7878:127.0.0.1:7878 user@your-linux-server
  # Open http://127.0.0.1:7878 locally, or point MCP HTTP client to http://127.0.0.1:7878/mcp
  ```
- **LAN / Reverse Proxy (Nginx / Caddy with TLS)**: Edit `/etc/nerowire/server.env`, keep `NEROWIRE_API_TOKEN` enabled, set `NEROWIRE_BIND=0.0.0.0:7878`, and restart `sudo systemctl restart nerowire-server`.

---

## Uninstalling Cleanly

```bash
sudo bash packaging/linux/uninstall.sh
```
