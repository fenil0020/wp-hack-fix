# WordPress Security Audit System - Setup Guide

## Prerequisites

- **Docker Desktop** installed and running
  - Windows: https://docs.docker.com/desktop/install/windows-install/
  - Mac: https://docs.docker.com/desktop/install/mac-install/
  - Linux: https://docs.docker.com/engine/install/

## Steps

### 1. Extract the project

Unzip `wp-security-audit.zip` to wherever you want (e.g. your home directory or Desktop).

### 2. Open a terminal in the project folder

```bash
cd wordpress-security-audits
```

### 3. Make sure Docker is running

```bash
docker info
```

If you get an error, open Docker Desktop and wait for it to start.

### 4. Build and start the container

```bash
docker compose up -d --build
```

This will:
- Download the Python 3.12 base image (first time only)
- Install all dependencies automatically
- Start the audit server

### 5. Verify it's running

```bash
docker compose ps
```

You should see `wp-security-audit` with status **Up (healthy)**.

### 6. Access the application

Open your browser and go to:

```
http://localhost:5050
```

## Useful Commands

| Action | Command |
|---|---|
| View logs | `docker compose logs -f` |
| Stop the server | `docker compose down` |
| Restart the server | `docker compose restart` |
| Rebuild after code changes | `docker compose up -d --build` |

## Troubleshooting

- **Port 5050 already in use?** Edit the `.env` file and change `WP_AUDIT_PORT` to another port (e.g. `5051`), then run `docker compose up -d` again.
- **Container exits immediately?** Run `docker compose logs` and check for errors.
- **"Cannot connect to Docker daemon"** Make sure Docker Desktop is open and running.
- **Build fails on first run?** Make sure you have internet access (Docker needs to download the base image).
