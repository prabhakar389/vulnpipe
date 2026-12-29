# VulnPipe deployment (beginner guide)

## What this package deploys

This adds a Streamlit web dashboard to the existing VulnPipe Python CLI. It preserves the original Nmap/OpenVAS parsing, analysis, CVSS scoring, safety checks and report generation, and adds scan diffing, CSV/SARIF exports, and inline report previews. The dashboard can generate a sample report, import XML scans, launch an authorised private-network scan, compare two scans, and download HTML/Markdown/JSON/CSV/SARIF reports.

**Architecture:** Dockerised Streamlit + Python CLI + Nmap. Greenbone/OpenVAS is a separate service and is connected over GVM TLS. This package does not bundle the large Greenbone feed/database stack.

> **Hosting note (Vercel vs container VPS):** Standard Vercel Serverless Functions do not support persistent Streamlit WebSockets or raw-socket Nmap scans. `Dockerfile.vercel` keeps CORS and XSRF protection enabled and is only suitable for container runtimes; for reliable real scanning, deploy with `docker-compose.yml` on a VPS, or use a container host (Fly.io, Railway, Render) with private VPN access.

## Easiest reliable deployment: Ubuntu VPS + Docker Compose

Recommended starting server: Ubuntu 24.04 LTS, 4 vCPU, 16 GB RAM, 100 GB SSD. Greenbone may need additional RAM/storage depending on feed size and concurrent tasks. Keep Greenbone on a private network/VPN.

1. Create an Ubuntu 24.04 VPS with your cloud provider. Allow SSH only from your own IP. Do not open port 8501 or GVM port 9390 to the public internet.
2. Connect over SSH and install Docker:

```bash
sudo apt update
sudo apt install -y ca-certificates curl git
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
```

Log out and SSH in again so the Docker group change applies.

3. Copy this project folder to the server (or push it to a private Git repository and clone it):

```bash
git clone YOUR_PRIVATE_REPOSITORY_URL vulnpipe
cd vulnpipe
```

4. Create the environment file and set a strong password:

```bash
cp .env.example .env
nano .env
```

Replace `VULNPIPE_WEB_PASSWORD` with a long random password. If Greenbone is already running on a private host, uncomment and set `GVM_HOST`, `GVM_PORT`, `GVM_USERNAME`, and `GVM_PASSWORD`. Do not commit `.env` to Git.

5. Build and start:

```bash
docker compose up -d --build
```

6. Check status and logs:

```bash
docker compose ps
docker compose logs -f vulnpipe
```

7. Open the dashboard securely. The service listens on `127.0.0.1:8501` on the VPS, not the public interface. From your own computer, create an SSH tunnel:

```bash
ssh -L 8501:127.0.0.1:8501 YOUR_SERVER_USER@YOUR_SERVER_IP
```

Then open `http://localhost:8501` in your browser and sign in with the password from `.env`.

For a public website, put a maintained HTTPS reverse proxy (for example Caddy or Nginx) in front of the dashboard, configure a real domain and TLS certificate, and add firewall rules. Do not simply change the port binding to `0.0.0.0:8501`.

## Connect Greenbone / OpenVAS

Greenbone Community Edition is a separate multi-container system with its own persistent volumes, feed synchronisation and administration. Follow the official Greenbone Community Containers deployment guide: https://greenbone.github.io/docs/latest/22.4/container/ .

Place the VulnPipe host and Greenbone host on the same private network or VPN. Configure the GVM TLS endpoint and credentials in `.env`. The GVM account must have permission to create targets/tasks and retrieve reports. Ensure the Greenbone TLS certificate is trusted by your environment; do not disable certificate verification in production. Confirm the GVM port and report format/API compatibility with your Greenbone release.

If GVM is not configured, use the dashboard with the OpenVAS checkbox off; Nmap scanning and reports still work. A scan with OpenVAS enabled can take a long time. The dashboard waits for the CLI scan to finish; do not restart the container mid-scan.

## First test

1. Sign in to the dashboard.
2. Open **Demo** and click **Generate demo report**. This does not scan a network.
3. Open **Reports** and download the HTML, Markdown and JSON files.
4. For a real test, use a dedicated host-only lab network (for example a VirtualBox host-only subnet) with written authorisation. Start with a single private lab IP and the `quick` profile.
5. Enable OpenVAS only after GVM connectivity has been configured and tested.

## Updating the application

```bash
git pull
docker compose up -d --build
```

Reports are stored in the named Docker volume `vulnpipe_reports`. Back it up before server changes. To inspect the volume, use `docker volume ls` and `docker volume inspect vulnpipe_vulnpipe_reports` (Compose may prefix the project name).

## Troubleshooting

- `VULNPIPE_WEB_PASSWORD is not configured`: edit `.env`, then run `docker compose up -d`.
- Nmap permission errors: ensure Compose retains `NET_RAW` and `NET_ADMIN`; do not run arbitrary scans as a workaround.
- OpenVAS connection errors: verify private network routing, GVM TLS endpoint, port, credentials, and Greenbone task permissions.
- No report appears: inspect `docker compose logs -f vulnpipe`; CLI output and exit code are shown in the dashboard.
- Container does not start: `docker compose build --no-cache && docker compose up -d`.

## Safety and operational limits

- Only scan networks you own or have explicit written permission to test.
- The web form allows only private/loopback addresses and caps a scan at 256 addresses. The underlying CLI safety checks remain enabled.
- Do not expose the dashboard or GVM management port directly to the internet. Use HTTPS, a firewall, VPN, strong unique passwords and restricted administrator access.
- The dashboard password is a simple single-password gate, not enterprise identity management or multi-user role-based access control. For a production service, add an identity-aware proxy and audit access.
- Scan reports can contain sensitive network details. Keep the report volume private, restrict backups and never publish raw reports publicly.
