# Usage

## Docker Compose

Save the example as `compose.yaml` in an empty folder.

```yaml
# `docker compose up -d` starts core and postgres.
# `--profile full` adds the admin page, the agent and its Docker proxy.
# `--profile agent` adds only the agent.
name: patrolon

services:
  core:
    image: ghcr.io/patrolon/patrolon-core:latest
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      PATROLON_DATABASE_URL: postgres://patrolon:${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD in .env}@postgres:5432/patrolon?sslmode=disable
      PATROLON_ADMIN_TOKEN: ${PATROLON_ADMIN_TOKEN:-}
      PATROLON_ADMIN_RECOVERY: ${PATROLON_ADMIN_RECOVERY:-false}
      PATROLON_PUBLIC_URLS: ${PATROLON_PUBLIC_URLS:-}
      PATROLON_LOG_LEVEL: ${PATROLON_LOG_LEVEL:-info}
      PATROLON_CPU_THRESHOLD: ${PATROLON_CPU_THRESHOLD:-90}
      PATROLON_MEMORY_THRESHOLD: ${PATROLON_MEMORY_THRESHOLD:-90}
      PATROLON_DISK_THRESHOLD: ${PATROLON_DISK_THRESHOLD:-90}
      PATROLON_POOL_THRESHOLD: ${PATROLON_POOL_THRESHOLD:-80}
      PATROLON_DRIVE_TEMPERATURE_THRESHOLD: ${PATROLON_DRIVE_TEMPERATURE_THRESHOLD:-55}
      PATROLON_HISTORY_DAYS: ${PATROLON_HISTORY_DAYS:-90}
      PATROLON_CHECKS_BLOCK_PRIVATE: ${PATROLON_CHECKS_BLOCK_PRIVATE:-false}
      # Native Push address; relay.patrolon.dev is not live yet (TODO).
      PATROLON_RELAY_URL: ${PATROLON_RELAY_URL:-}
      # Only the admin page's proxy may name the client address.
      PATROLON_TRUSTED_PROXIES: ${PATROLON_TRUSTED_PROXIES:-172.30.57.6}
    volumes:
      - core-data:/var/lib/patrolon
    ports:
      - "${PATROLON_PORT:-8080}:8080"
    depends_on:
      postgres:
        condition: service_healthy
    networks: [backend, frontend, proxy]

  postgres:
    image: postgres:17-alpine
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp, /var/run/postgresql]
    cap_drop: [ALL]
    # What the entrypoint needs to own the data folder and leave root.
    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID]
    security_opt: ["no-new-privileges:true"]
    environment:
      POSTGRES_USER: patrolon
      POSTGRES_DB: patrolon
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD in .env}
    volumes:
      - postgres-data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U patrolon -d patrolon"]
      interval: 5s
      timeout: 3s
      retries: 12
    networks: [backend]

  admin:
    profiles: [full, admin]
    image: ghcr.io/patrolon/patrolon-admin:latest
    restart: unless-stopped
    # The image runs as uid 101 and writes only below /tmp.
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      # Proxies in front of the admin page whose forwarded address it believes.
      TRUSTED_PROXIES: ${PATROLON_ADMIN_TRUSTED_PROXIES:-}
    ports:
      # Reachable from this machine only, unless PATROLON_ADMIN_BIND opens it.
      - "${PATROLON_ADMIN_BIND:-127.0.0.1}:${PATROLON_ADMIN_PORT:-8081}:8080"
    depends_on:
      core:
        condition: service_healthy
    networks:
      proxy:
        ipv4_address: 172.30.57.6

  dockerproxy:
    profiles: [full, agent]
    image: ghcr.io/patrolon/patrolon-dockerproxy:latest
    restart: unless-stopped
    network_mode: none
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 128m
    pids_limit: 128
    # The group that owns the Docker socket on this host.
    group_add:
      - "${DOCKER_GID:-999}"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - docker-proxy:/run/patrolon

  agent:
    profiles: [full, agent]
    image: ghcr.io/patrolon/patrolon-agent-linux:latest
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 256m
    pids_limit: 128
    # The group of the proxy's socket.
    group_add:
      - "65532"
    environment:
      PATROLON_CORE_URL: http://core:8080
      # Traffic stays on the compose network.
      PATROLON_ALLOW_HTTP: "true"
      PATROLON_PAIRING_CODE: ${PATROLON_PAIRING_CODE:-}
      PATROLON_HOST_NAME: ${PATROLON_HOST_NAME:-}
      HOST_PROC: /host/proc
      HOST_SYS: /host/sys
    volumes:
      - docker-proxy:/run/patrolon
      - agent-data:/var/lib/patrolon
      # Only the files the agent reads, not the whole of /proc.
      - /proc/stat:/host/proc/stat:ro
      - /proc/meminfo:/host/proc/meminfo:ro
      - /proc/loadavg:/host/proc/loadavg:ro
      - /proc/uptime:/host/proc/uptime:ro
      - /proc/1/net/dev:/host/proc/1/net/dev:ro
      - /sys:/host/sys:ro
    depends_on:
      dockerproxy:
        condition: service_healthy
      core:
        condition: service_healthy
    networks: [frontend]

networks:
  frontend:
  backend:
    internal: true
  proxy:
    ipam:
      config:
        - subnet: 172.30.57.0/29

volumes:
  postgres-data:
  core-data:
  docker-proxy:
  agent-data:
```

Next to it, a `.env` file:

```sh
# Required. Used inside a URL: openssl rand -hex 24
POSTGRES_PASSWORD=
# First sign in to the admin page and recovery: openssl rand -hex 32
PATROLON_ADMIN_TOKEN=
# Addresses the phone reaches Core at, for the QR code.
PATROLON_PUBLIC_URLS=http://192.168.1.10:8080
```

All variables are listed in the [environment variables page](https://patrolon.dev/docs/en/install/env.html).

```sh
docker compose up -d
docker compose exec core /patrolon-core pair
```

`pair` prints a single use code (5 minutes). With `PATROLON_PUBLIC_URLS` set it
also prints the QR code the app scans.

HTTP and TCP checks can be created by every paired phone, not only by the
administrator, and by default they reach this machine and private networks, as
LAN monitoring needs. Link local and cloud metadata addresses are always
refused. `PATROLON_CHECKS_BLOCK_PRIVATE=true` in `.env` also refuses loopback,
private (RFC 1918, `fc00::/7`) and `100.64.0.0/10` addresses, which stops LAN
checks, including existing ones.

## Admin page and agent

Set `PATROLON_ADMIN_TOKEN` and `DOCKER_GID` in `.env`.

```sh
docker compose --profile full up -d
docker compose exec core /patrolon-core pair --agent   # put the code in .env as PATROLON_PAIRING_CODE
docker compose --profile full up -d agent
```

The admin page is at `http://127.0.0.1:8081` and reachable from that machine
only. Set `PATROLON_ADMIN_BIND=0.0.0.0` to open it to the network, or use an SSH
tunnel (`ssh -L 8081:127.0.0.1:8081 <host>`). For agents on other machines see the
[agent installation page](https://patrolon.dev/docs/en/install/agent.html). What the Docker proxy lets through,
and the `PROXY_*` variables that restrict it further (set them on `dockerproxy`),
are on the [Docker integration page](https://patrolon.dev/docs/en/integrations/docker.html).

## Build from the sources

Core builds from this repository alone. The profiles also need `patrolon-admin`,
`patrolon-agent-linux` and `patrolon-dockerproxy` next to `patrolon-core`. Save the example above as `patrolon-core/compose.yaml` and this
as `patrolon-core/compose.override.yaml`, then run
`docker compose up -d --build` in `patrolon-core`.

```yaml
services:
  core:
    build:
      context: .
  admin:
    build:
      context: ../patrolon-admin
  dockerproxy:
    build:
      context: ../patrolon-dockerproxy
  agent:
    build:
      context: ../patrolon-agent-linux
      target: agent
```

## TrueNAS SCALE

It has not been tried on TrueNAS yet. Use
*Apps > Discover Apps > Install via YAML* and replace the password, the token and
the address:

```yaml
services:
  core:
    image: ghcr.io/patrolon/patrolon-core:latest
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      PATROLON_DATABASE_URL: postgres://patrolon:CHANGE_DB_PASSWORD@postgres:5432/patrolon?sslmode=disable
      # Empty keeps the admin page off. Put the output of `openssl rand -hex 32`
      # here; example values are refused.
      PATROLON_ADMIN_TOKEN: ""
      PATROLON_ADMIN_RECOVERY: "false"
      PATROLON_PUBLIC_URLS: http://192.168.1.10:8080
      PATROLON_TRUSTED_PROXIES: 172.30.57.6
    volumes:
      - core-data:/var/lib/patrolon
    ports: ["8080:8080"]
    depends_on:
      postgres:
        condition: service_healthy
    networks: [default, proxy]
  postgres:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: patrolon
      POSTGRES_DB: patrolon
      POSTGRES_PASSWORD: CHANGE_DB_PASSWORD
    volumes:
      - postgres-data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U patrolon -d patrolon"]
      interval: 5s
      retries: 12
  admin:
    image: ghcr.io/patrolon/patrolon-admin:latest
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    # Open to the network and without TLS: keep it on a trusted LAN.
    ports: ["8081:8080"]
    depends_on:
      core:
        condition: service_healthy
    networks:
      proxy:
        ipv4_address: 172.30.57.6
networks:
  default:
  proxy:
    ipam:
      config:
        - subnet: 172.30.57.0/29
volumes:
  core-data:
  postgres-data:
```

Create a pairing code from the TrueNAS shell with
`docker exec <core container> /patrolon-core pair`. Use a database password that
needs no escaping in a URL (`openssl rand -hex 24`). For the agent on this or
another machine see `patrolon-agent-linux`.

## Command line

Run inside the container: `docker compose exec core /patrolon-core <command>`.

| Command | |
|---|---|
| `pair [--agent]` | code for a phone or an agent |
| `devices list`, `devices revoke <id>` | revoking also erases the push key |
| `apikey create <name>`, `apikey list`, `apikey revoke <id>` | custom ingest keys |

## TLS

Core does not create certificates. Over plain HTTP, tokens and data can be read
on the network; use a reverse proxy outside a trusted LAN and do not publish
port 8080 to the internet. Example for an existing Traefik, in a
`compose.override.yaml`:

```yaml
services:
  core:
    # Only Traefik and the admin page reach Core.
    ports: !reset []
    labels:
      - traefik.enable=true
      - traefik.http.routers.patrolon.rule=Host(`patrolon.example.com`)
      - traefik.http.routers.patrolon.tls.certresolver=letsencrypt
      - traefik.http.services.patrolon.loadbalancer.server.port=8080
      - traefik.docker.network=traefik
    networks: [backend, frontend, proxy, traefik]
networks:
  traefik:
    external: true
```

Traefik now reaches Core (port 8080) directly, so Core must trust its address
next to the admin page's. In `.env`:

```sh
PATROLON_PUBLIC_URLS=https://patrolon.example.com
# The admin page and Traefik. Find Traefik's address with:
#   docker network inspect traefik
PATROLON_TRUSTED_PROXIES=172.30.57.6,172.18.0.2
```

Without it every client behind Traefik shares one address, and with it one rate
limit and one pairing attempt limit. Core takes the client from
`X-Forwarded-For`: the rightmost address that is not a trusted proxy. List only
proxies, never a whole network that clients connect from. Give Traefik a fixed
address so that the setting stays valid, and leave its `forwardedHeaders.insecure`
off.

To route the admin page through Traefik too, label the `admin` service the same
way (port 8080) and add `traefik` to its networks, keeping the fixed address on
`proxy`,
and set `PATROLON_ADMIN_TRUSTED_PROXIES=172.18.0.2`, the address Traefik reaches
it from. Core keeps trusting the admin page at `172.30.57.6`.

The example uses the subnet `172.30.57.0/29` between admin and Core. If it
is taken, change it there together with `PATROLON_TRUSTED_PROXIES`.

### What the pinned Core key protects

Core has an Ed25519 identity derived from the master key. A phone receives it in
the QR code (or in the pairing reply) and asks Core to sign a fresh nonce, so a
different server answering at the same address is detected. It does **not** stop
an attacker on a plain HTTP network who forwards traffic live to the real Core:
the signature passes through, and tokens and data can be read or changed. A code
typed by hand also trusts whoever answers the first time. Use HTTPS.

## Backup and restore

Two things are needed: the database and the master key that encrypts its
secrets. Keep them in separate places. Without the key, push keys and channel
secrets are lost.

```sh
docker compose exec -T postgres pg_dump -U patrolon -Fc patrolon > patrolon.dump
docker compose cp core:/var/lib/patrolon/master.key master.key
```

Restore on a fresh install (same `.env`), before Core has started:

```sh
docker compose up -d postgres
docker compose exec -T postgres pg_restore -U patrolon -d patrolon --clean --if-exists < patrolon.dump
docker compose create core
docker run --rm -v patrolon_core-data:/keys -v "$PWD":/backup:ro postgres:17-alpine \
  install -o 65532 -g 65532 -m 600 /backup/master.key /keys/master.key
docker compose up -d
```

## Upgrade

Back up first. Migrations run when Core starts; downgrades are not supported.
The examples follow `latest`, so pull and restart:

```sh
docker compose pull
docker compose up -d                             # add --profile full if used
```

## Development

Core runs on the host with live reload (`air`, fetched by `make dev`). It needs
Go and a PostgreSQL of its own, for example:

```sh
docker run -d --rm --name patrolon-db -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17-alpine
```

`make dev` reads `.env` in this folder:

```sh
PATROLON_DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable
PATROLON_KEY_FILE=./tmp/master.key
PATROLON_LOG_FORMAT=text
PATROLON_ADMIN_TOKEN=
```

```sh
make dev
```

Tests and lint; database tests are skipped without the variable:

```sh
export PATROLON_TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable'
go test -race ./...
golangci-lint run ./...
```
