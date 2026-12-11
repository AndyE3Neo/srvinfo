# Inventory schema / Схема инвентаря

The YAML files in this folder are the **single source of truth**. Everything in `docs/` and
`diagrams/` is generated from them — never edit generated files by hand.

Файлы YAML в этой папке — **единственный источник правды**. Всё в `docs/` и `diagrams/`
генерируется из них; сгенерированные файлы руками не правятся.

---

## `meta.yaml` — project metadata / метаданные проекта

| Field | Type | Required | Meaning |
|---|---|---|---|
| `project` | string | yes | Project name. |
| `data_status` | `sample` \| `partial` \| `verified` | yes | `sample` = placeholder data, do not trust; `partial` = real but incomplete; `verified` = confirmed against a fresh audit. Shown as a banner on every generated page. |
| `updated` | date `YYYY-MM-DD` | yes | Date of the last inventory edit. |
| `review_cycle_days` | int | yes | How often the inventory must be re-verified. Drives the staleness warning. |
| `owner` | string | yes | Who is responsible for keeping this current. |
| `conventions` | map | no | Free-form notes: naming, IP plan, secret storage. |

## `servers.yaml` — hosts / хосты

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | slug | yes | Stable key, `[a-z0-9-]`, unique. Referenced by every other file. |
| `name` | string | yes | Human-readable name. |
| `provider` | string | yes | Hosting provider. |
| `status` | `active` \| `maintenance` \| `planned` \| `retired` | yes | Lifecycle state. `retired` hosts are excluded from diagrams. |
| `role` | slug list | yes | `edge`, `app`, `db`, `monitoring`, `backup`, `dns`, `mail`, `vpn`, `ci`, `storage`. |
| `environment` | `prod` \| `stage` \| `lab` | yes | Environment. |
| `criticality` | `low` \| `medium` \| `high` \| `critical` | yes | Drives RTO/RPO expectations and backup checks. |
| `location.city` / `.country` / `.datacenter` | string | no | Where the box physically is (jurisdiction matters for data protection). |
| `ipv4_public` / `ipv6_public` | string | no | Public addresses. |
| `private_ips` | list of `{iface, cidr, network}` | no | Private/VPN addressing; `network` links to `networks.yaml`. |
| `ssh.port` / `.user` / `.auth` / `.jump_host` | mixed | yes | Access path. `auth` describes the method (`key:ed25519`, `key+mfa`), never the secret itself. |
| `os` | `{distro, version, kernel, arch}` | no | Filled from the audit. |
| `resources` | `{cpu_cores, ram_gb, disk_gb, traffic_tb}` | no | Filled from the audit. |
| `backups` | `{enabled, target, schedule, retention, last_restore_test}` | yes | A host without a documented restore test is flagged by the validator. |
| `monitoring` | `{agent, checks[]}` | no | What watches this host. |
| `secrets_ref` | string | yes | **Where** credentials live (password-manager path, e.g. `vault://vps/ssh/vps-edge-01`). Never the credential. |
| `notes` | string | no | Free text. |

## `services.yaml` — services / сервисы

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | slug | yes | Unique key. |
| `server_id` | slug | yes | Must exist in `servers.yaml`. |
| `name` | string | yes | Service name. |
| `kind` | `systemd` \| `docker` \| `native` \| `external` | yes | How it runs. |
| `unit` | string | no | systemd unit or process name (required when `kind: systemd`). |
| `container_id` | slug | no | Link to `containers.yaml` (required when `kind: docker`). |
| `status` | `running` \| `stopped` \| `planned` \| `retired` | yes | Current state. |
| `purpose` | string | yes | One line: what it is for. |
| `ports` | list of port objects | no | See below. |
| `depends_on` | slug list | no | Service ids this one needs. Cycles are reported by the validator. |
| `config_path` / `data_paths` / `log_paths` | string / list | no | Where things live on disk. |
| `reverse_proxy` | `{via, hostname, path, tls}` | no | How it is exposed to the internet. |
| `backup` | `{covered, method, schedule}` | no | Whether its data is in a backup. |
| `secrets_ref` | string | no | Where its credentials live. |
| `docs_url` | string | no | Upstream documentation. |
| `notes` | string | no | Free text. |

**Port object**

| Field | Type | Meaning |
|---|---|---|
| `proto` | `tcp` \| `udp` | Transport. |
| `port` | int or `"start-end"` | Port or range. |
| `bind` | string | Bind address as reported by `ss` (`0.0.0.0`, `127.0.0.1`, `::`). |
| `exposure` | `public` \| `vpn` \| `private` \| `localhost` | Who can reach it. `public` means internet-reachable and must be justified in `purpose`. |
| `allowed_from` | string | `any`, a CIDR, or a client id. |
| `purpose` | string | Why this port is open. |

## `containers.yaml` — Docker / контейнеры

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | slug | yes | Unique key. |
| `server_id` | slug | yes | Host. |
| `name` | string | yes | Container name as in `docker ps`. |
| `image` / `tag` | string | yes | Image reference. |
| `digest` | string | no | Pinned digest, when the deployment pins one. |
| `compose_file` | path | no | Source of truth for the stack. |
| `restart_policy` | `no` \| `on-failure` \| `always` \| `unless-stopped` | yes | Restart behaviour. |
| `networks` | list of `{name, mode}` | yes | Docker networks; `mode` is `bridge` \| `host` \| `macvlan` \| `overlay`. |
| `volumes` | list of `{host, container, mode}` | no | Persisted state — anything not listed here is lost on recreate. |
| `env_from` | string | no | `.env` / compose path holding configuration. |
| `ports` | list of port objects | no | Same shape as services. |
| `healthcheck` | string | no | Healthcheck command or `none`. |
| `depends_on` | slug list | no | Other container ids. |
| `update_policy` | `manual` \| `watchtower` \| `renovate` \| `pinned` | yes | How the image gets updated. |
| `notes` | string | no | Free text. |

## `interconnects.yaml` — links between things / связи

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | slug | yes | Unique key. |
| `type` | `wireguard` \| `ssh-tunnel` \| `db-replication` \| `backup` \| `monitoring` \| `dns` \| `http-api` \| `reverse-proxy` \| `smtp` \| `file-share` \| `mesh-vpn` | yes | Link kind. |
| `from` / `to` | id | yes | Server, client, service or external id. |
| `direction` | `->` \| `<->` | yes | Data flow direction. |
| `transport` | string | yes | `udp/51820`, `tcp/5432`, HTTPS, etc. |
| `purpose` | string | yes | What travels over it. |
| `criticality` | `low` \| `medium` \| `high` \| `critical` | yes | Impact if it breaks. |
| `auth` | string | yes | How the link is authenticated (`wg-keys`, `tls-client-cert`, `password+ssl`). |
| `config_ref` | string | no | File or inventory location holding the configuration. |
| `notes` | string | no | Free text. |

## `clients.yaml` — who connects / кто подключается

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | slug | yes | Unique key. |
| `name` | string | yes | Human name. |
| `type` | `workstation` \| `mobile` \| `server` \| `ci-runner` \| `browser` \| `api-client` \| `network` \| `external-service` | yes | Kind of client. |
| `os` | string | no | Operating system. |
| `location` | string | no | Where it connects from (affects firewall rules). |
| `access_via` | `public` \| `vpn` \| `bastion` \| `none` | yes | How it reaches the fleet. |
| `connects_to` | id list | yes | Services, servers or interconnects it uses. Ids are validated. |
| `auth` | string | yes | `ssh-key`, `mfa+password`, `oauth`, `api-token`… |
| `owner` | string | no | Responsible person. |
| `secrets_ref` | string | no | Where its credentials live. |

## `networks.yaml` — address plans / планы адресации

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | slug | yes | Unique key. |
| `name` | string | yes | Network name. |
| `cidr` | CIDR | yes | Overlapping networks are reported by the validator. |
| `purpose` | `public` \| `wireguard` \| `docker-bridge` \| `db-replication` \| `management` \| `backup` | yes | Why it exists. |
| `gateway` | IP | no | Gateway address. |
| `dns` | IP list | no | Resolvers. |
| `members` | list of `{ref, ip}` | no | Which hosts have an address here. |

## `domains.yaml` — DNS and TLS / домены и сертификаты

| Field | Type | Required | Meaning |
|---|---|---|---|
| `domain` | FQDN | yes | The name. |
| `registrar` / `dns_provider` | string | yes | Who runs it. |
| `resolves_to` | id | yes | Server or service id. |
| `records` | list of `{type, name, value}` | no | Key records (`A`, `AAAA`, `MX`, `TXT`). |
| `tls` | `{issuer, expires, auto_renew, method}` | no | Certificate status. |
| `notes` | string | no | Free text. |

---

## Adding to the inventory

1. Edit the relevant YAML file.
2. Run `tools/validate.py` — it checks ids, references, port collisions, cycles, overlaps
   and staleness.
3. Run `tools/build_docs.py` — regenerates the vault and diagrams.

## Cross-file invariants enforced by the validator

- Every `server_id` / `container_id` / `from` / `to` / `connects_to` / `resolves_to` reference resolves.
- Service `depends_on` and container `depends_on` graphs are acyclic.
- No two services on the same host bind the same `(proto, port)` on overlapping bind addresses.
- Every `exposure: public` port on a host with a firewall is matched by an explicit rule.
- Every host has a `secrets_ref` and a `backups` block with `last_restore_test`.
- `data_status: sample` blocks a release build (see `tools/build_docs.py --strict`).
