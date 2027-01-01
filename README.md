<div align="center">

<h1>🧠 Patrolon Core</h1>

<h3>Your infrastructure. Always on patrol.</h3>

<p><b>The brain of your patrol: it watches, decides what is an incident and tells you, all on your own server.</b></p>

<p>
  <a href="https://github.com/patrolon/patrolon-core/actions/workflows/ci.yml"><img src="https://github.com/patrolon/patrolon-core/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/license-AGPL_3.0_or_later-3DD6A3?style=for-the-badge" alt="license AGPL 3.0 or later">
  <img src="https://img.shields.io/badge/Go-1.27.5-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.27.5">
  <img src="https://img.shields.io/badge/PostgreSQL-17-4169E1?style=for-the-badge&logo=postgresql&logoColor=white" alt="PostgreSQL 17">
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker">
</p>

<p>
  <a href="https://patrolon.dev/docs"><img src="https://img.shields.io/badge/📖_Read_the_documentation-patrolon.dev%2Fdocs-3DD6A3?style=for-the-badge&labelColor=0d1117" height="48" alt="Read the documentation at patrolon.dev/docs"></a>
</p>

<p>
  <b>🧠 Core</b> ·
  <a href="https://github.com/patrolon/patrolon-admin">🖥️ Admin</a> ·
  <a href="https://github.com/patrolon/patrolon-agent-linux">🐧 Agent</a> ·
  <a href="https://github.com/patrolon/patrolon-dockerproxy">🚧 Docker proxy</a> ·
  <a href="https://github.com/patrolon/patrolon-protocol">📜 Protocol</a>
</p>

</div>

Patrolon is a self hosted monitoring system for a home lab or a small server
setup, and Core is its backend. It gathers the state of hosts, Docker containers,
disks and UPS units, opens incidents on its own and notifies you.

Patrolon only monitors. It runs no commands on your machines, and it does not
start, stop or change anything it watches.

## ✨ Highlights

| Feature | What you get |
|---|---|
| 📊 **Monitoring** | Hosts, Docker containers, disks and UPS units |
| 🚨 **Incidents** | Opened and resolved automatically |
| 🔔 **Notifications** | ntfy, webhook, Telegram and Native Push, retried for 24 hours |
| 🔋 **UPS** | Network UPS Tools, read only |
| 🧩 **Open to your tools** | HTTP and TCP checks through the API, script data through REST ingest with API keys |
| 🔐 **Safe by design** | Runs no commands and changes nothing it watches |

## 🏗️ Architecture

```mermaid
flowchart LR
  app[Mobile app] -->|HTTPS, WebSocket| core
  admin[Admin page] -->|/api| core
  agent[Linux agent] -->|outbound WebSocket| core
  agent --> proxy[Read only Docker proxy] --> docker[(Docker socket)]
  scripts[Custom sources] -->|REST ingest, API key| core
  core[Core] --> db[(PostgreSQL)]
  core -->|read only| upsd[NUT server]
  core -->|HTTP and TCP checks| targets[Your services]
  core --> channels[ntfy, webhook, Telegram]
```

## 📖 Documentation

Setup, configuration and everyday use live on the website.

| Guide | Inside |
|---|---|
| **[Get started](https://patrolon.dev/docs/en/guide/)** | What Patrolon is and how the parts fit |
| **[Install Core](https://patrolon.dev/docs/en/install/core.html)** | Core and PostgreSQL |
| **[Environment variables](https://patrolon.dev/docs/en/install/env.html)** | Every setting |
| **[HTTPS](https://patrolon.dev/docs/en/install/https.html)** | TLS and reverse proxy |
| **[Integrations](https://patrolon.dev/docs/en/integrations/)** | UPS, scripts, notification channels and more |
| **[Scenarios](https://patrolon.dev/docs/en/scenarios/first-setup.html)** | First sign in, pairing, incidents, backup |

## 🛡️ Security promise

* The Docker socket is reached only through a proxy that passes a few read requests.
* The admin page listens on the local machine unless you open it, and its password is stored as an argon2id hash.
* Stored secrets are encrypted with a master key that stays on your server.
* Plain HTTP is not safe outside a trusted network: put TLS in front.

The full picture, limits included, is on the **[security page](https://patrolon.dev/docs/en/security.html)**.

<details>
<summary>🔏 <b>Verify the image</b></summary>
<br>

Image: `ghcr.io/patrolon/patrolon-core`. Release images carry an SBOM and build provenance and are signed with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (keyless).

```sh
cosign verify ghcr.io/patrolon/patrolon-core:0.0.3 \
  --certificate-identity-regexp '^https://github\.com/patrolon/patrolon-core/\.github/workflows/ci\.yml@refs/(heads/main|tags/v.+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

</details>

## 🧪 Development

`make dev` starts it. More in the **[development guide](https://patrolon.dev/docs/en/development.html)**.

## 🏷️ Releasing

Merge a pull request. When it changes what is shipped (`feat`, `fix`, `perf`,
`refactor`, `revert` or a dependency update), CI releases the next patch version
of the image and tags it.

## ⚖️ License

[GNU Affero General Public License v3.0 or later](LICENSE), with an
[additional permission for application stores](LICENSE-APP-STORE-EXCEPTION.md).
`patrolon-protocol` is licensed under Apache 2.0.

Copyright (C) 2026 Orkun KARAKUŞ

The "Patrolon" name and logo belong to Orkun KARAKUŞ. Derived products must use a different name and logo.

<div align="center">
<br>
<sub>🛡️ Patrolon by <a href="https://orkunkarakus.com">Orkun KARAKUŞ</a></sub>
</div>

## 👨‍💻 Author

<div align="center">

<a href="https://orkunkarakus.com">
  <img src="docs/images/author.svg" width="100%" alt="Designed and built by Orkun KARAKUŞ">
</a>

<p>
  <a href="https://orkunkarakus.com"><img src="https://img.shields.io/badge/🌍_orkunkarakus.com-3DD6A3?style=for-the-badge" alt="orkunkarakus.com"></a>
</p>

</div>
