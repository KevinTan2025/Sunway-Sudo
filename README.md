<div align="center">

<img src="frontend/public/favicon.svg" alt="SUDO logo" width="88" height="88">

# SUDO

**A monitored open-source mirror for university networks**

APT package cache · verified installation images · status you can check for yourself

[![CI](https://github.com/KevinTan2025/Sunway-Sudo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/KevinTan2025/Sunway-Sudo/actions/workflows/ci.yml)
[![Production](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fsudo.kevin.moe%2Fapi%2Fv1%2Fversion&query=%24.version&label=production&color=1c5a59)](https://sudo.kevin.moe)
[![Status page](https://img.shields.io/badge/status-status.sudo.kevin.moe-123445)](https://status.sudo.kevin.moe)
![IPv4 and IPv6](https://img.shields.io/badge/network-IPv4%20%2B%20IPv6-4b6b5f)

![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Vue](https://img.shields.io/badge/Vue-3.5-4FC08D?logo=vuedotjs&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![Vite](https://img.shields.io/badge/Vite-646CFF?logo=vite&logoColor=white)
![Nginx](https://img.shields.io/badge/Nginx-009639?logo=nginx&logoColor=white)
![Prometheus](https://img.shields.io/badge/Prometheus-E6522C?logo=prometheus&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-F46800?logo=grafana&logoColor=white)

[**Live mirror**](https://sudo.kevin.moe) · [**File browser**](https://sudo.kevin.moe/files/) · [**Alert centre**](https://sudo.kevin.moe/alerts/) · [**Status page**](https://status.sudo.kevin.moe)

</div>

---

## About

SUDO is the artefact of my capstone project at Sunway University.

Students and researchers pull Linux packages, security updates and installation images every day. Distant upstream servers are not always fast, and a plain download endpoint cannot tell you whether what it serves is current, intact or even reachable.

SUDO combines three parts to close that gap:

- 📦 **A package cache** that speeds up `apt` and never re-signs upstream metadata.
- 💿 **An image mirror** that publishes an ISO only after its signature, size and SHA-256 all check out.
- 🔭 **Operational transparency**: a public dashboard, plus an independent collector on a separate host that probes the service every minute over IPv4 and IPv6.

It runs as a single-node, best-effort service in AS204535 at **[sudo.kevin.moe](https://sudo.kevin.moe)**.

## What it serves

| | Releases | How content arrives |
|---|---|---|
| 📦 **APT packages** | Ubuntu 22.04 · 24.04 · 26.04<br>Debian 11 · 12 · 13 | Fetched on demand through Apt-Cacher NG and cached on first request. Clients keep verifying signatures with their own distribution keyrings. |
| 💿 **Installation images** | Ubuntu 22.04 · 24.04 · 26.04 (Desktop and Server)<br>Debian 11 · 12 · 13 (DVD 1) | Nine amd64 images. tunasync downloads each one into staging, where `gpgv`, size and SHA-256 checks must pass before it is published. The previous version is kept for 24 hours as a rollback. |

Debian 11 stays available as a retained archive after its standard LTS ended on 31 August 2026, and the dashboard says so beside it.

## How it fits together

```mermaid
flowchart LR
    subgraph clients["Campus clients"]
        apt["apt"]
        browser["Browser"]
    end

    subgraph origin["sudo.kevin.moe · AS204535 · IPv4 + IPv6"]
        nginx["Nginx (TLS)"]
        acng["Apt-Cacher NG<br/>on-demand package cache"]
        iso["ISO pipeline<br/>tunasync → gpgv + SHA-256 → publish"]
        api["FastAPI status API<br/>SQLite state"]
        web["Vue dashboard<br/>+ alert centre"]
        obs["Prometheus · Grafana<br/>(operators only)"]
    end

    upstream[("Ubuntu and Debian<br/>upstream servers")]
    collector["Independent status collector<br/>status.sudo.kevin.moe"]

    apt --> nginx
    browser --> nginx
    nginx --> acng
    nginx --> web
    nginx --> api
    acng --> upstream
    iso --> upstream
    collector -- "every 60 s · IPv4 + IPv6" --> nginx
```

## Highlights

- **Signed metadata stays signed.** The cache passes upstream `InRelease` files through untouched, and the backend checks every suite's signed metadata against the trusted distribution keyrings.
- **Verified-only publication.** An image that fails its signature, size or checksum check never replaces the published copy. Failed transfers retry within fixed limits.
- **Freshness you can see.** The dashboard shows each image's last check and last sync, a sync timeline, traffic history and live server metrics.
- **Copy-ready setup.** For every release the dashboard generates a deb822 `.sources` file that you can paste straight into `/etc/apt/sources.list.d/`.
- **A second pair of eyes.** The status collector runs on another host. Every minute it probes the website and API, an APT `InRelease` file and an ISO, over IPv4 and IPv6 (eight series), and checks control hosts so that a local network problem is not mistaken for an outage.
- **Reproducible operations.** systemd units, Nginx templates and host scripts all live in `deploy/`, and a full recovery can be rehearsed in a disposable QEMU virtual machine.

## Using the mirror

Example for Ubuntu 24.04. Save it as `/etc/apt/sources.list.d/sudo.sources`, then run `sudo apt update`:

```text
Types: deb
URIs: https://sudo.kevin.moe/ubuntu/
Suites: noble noble-updates
Components: main restricted universe multiverse
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://sudo.kevin.moe/ubuntu-security/
Suites: noble-security
Components: main restricted universe multiverse
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
```

The [dashboard](https://sudo.kevin.moe) has the matching snippet for each Ubuntu and Debian release. Installation images, with their `SHA256SUMS` and signatures, are listed in the [file browser](https://sudo.kevin.moe/files/).

## Evaluation at a glance

From the Capstone 2 evaluation (November to December 2026). The final report has the full method and data.

| Measure | Result |
|---|---|
| Formal observation | 14 days; every probe series was observed in every one-minute slot |
| Package-route availability | **98.83 %** (IPv4) · **98.85 %** (IPv6) |
| Website, API and ISO routes | **≥ 99.995 %** |
| Warm cache fetch vs direct upstream | **82–88 %** less time, measured from one client in Malaysia |
| Fault injection | Nine isolated cases: bounded retries, tampered candidates rejected, verified-only publication |

> [!NOTE]
> SUDO is a single-node prototype. It does not claim high availability or the ability to detect malicious upstream code.

## Repository layout

```text
backend/    sudo_mirror: FastAPI status API, SQLite state, ISO pipeline, package checks
frontend/   Vue 3 + TypeScript dashboard and alert centre (Vite, uPlot)
status/     sudo_status: the independent external status collector
deploy/     systemd units, Nginx, Apt-Cacher NG and observability config, host setup scripts
scripts/    release build, recovery rehearsal and benchmark helpers
tests/      deployment, release and status-collector tests
.github/    CI, production release and recovery rehearsal workflows
```

## Local development

You need Python 3.13, Node 24 and pnpm 11.25.

```bash
# Backend: install, then run the tests
python -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements-dev.txt
pip install --no-deps -e backend
PYTHONPATH=backend/src python -m pytest backend/tests tests

# Run the API against a scratch database
export SUDO_DB_PATH=var/dev.sqlite3
python -m sudo_mirror init-db
python -m uvicorn sudo_mirror.api:app --port 8000
```

```bash
# Frontend: /api is proxied to 127.0.0.1:8000 (set SUDO_API_PROXY to use another API)
pnpm --dir frontend install
pnpm --dir frontend dev
pnpm --dir frontend test
```

A few tests drive real Nginx or tunasync binaries. CI provides them through `SUDO_TEST_NGINX` and `SUDO_TEST_TUNASYNC`, and the tests skip themselves when those variables are not set.

## Delivery pipeline

| Workflow | Trigger | What it does |
|---|---|---|
| **CI** | Every push and pull request | Formatting (ruff, Prettier), dependency audits (pip-audit, pnpm audit), backend, deployment and frontend tests, a production build, then an offline-installable release archive that is smoke-installed from local wheels |
| **Production release** | Manual | Deploys a reviewed commit from `main` as a versioned artefact |
| **Recovery rehearsal** | Manual | Rebuilds the whole stack inside a disposable QEMU virtual machine, without touching any deployed server |

## Project journey

- **Capstone 1:** proposal for a hybrid mirror that caches packages on demand, mirrors installation images in full and makes its own health visible.
- **Early October 2026:** development platform, verified ISO pipeline, internal alert centre, recovery rehearsal, traffic history and file browser.
- **Mid to late October 2026:** production on its own host; interface redesign, independent status collector, key-only administration, live metrics, and a patched Apt-Cacher NG build that reaches upstreams over IPv4 first.
- **November 2026:** the development host was retired to save cost. Changes are now rehearsed locally or in QEMU, then applied to production inside announced maintenance windows. The 14-day formal observation ran from 13 to 27 November.
- **December 2026:** status polish and dependency updates released as `v0.3.0-prod.9`.

---

<div align="center">
<sub>Built by Kevin Tan as a Capstone project at Sunway University · 2026</sub>
</div>
