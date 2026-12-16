"""build_docs.py — generate the documentation vault and diagrams from the inventory.

Everything in docs/ and diagrams/ is derived from inventory/*.yaml. The generator
never invents facts: any field it cannot read becomes an explicit "not documented"
marker, so gaps are visible instead of silently absent.

Hand-written narrative lives in tools/content/ and is spliced in unchanged.

Usage
-----
    python tools/build_docs.py            # write docs/ and diagrams/
    python tools/build_docs.py --strict   # additionally fail on sample data
    python tools/build_docs.py --check    # fail if output would change (CI)
"""

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import mermaid
import parse_audit
from inventory import CRITICALITY_ORDER, Inventory, InventoryError, format_port

CONTENT_DIR = os.path.join(HERE, "content")

MISSING = "_(not documented)_"

# Отметка, которую несёт каждая страница и которая меняется при каждом запуске.
# Единственная недетерминированная строка в выводе, поэтому `--check` исключает
# именно её, а не сравнивает файлы целиком.
#
# The marker every page carries, and which changes on every run. It is the only
# non-deterministic line in the output, so `--check` excludes exactly this line
# instead of comparing whole files.
GENERATED_MARKER = "Сгенерировано "

# Which banner to shout at the top of every page, by data_status.
STATUS_BANNER = {
    "sample": ("> [!WARNING]\n"
               "> **Данные примерные / SAMPLE DATA.** В инвентаре стоят демонстрационные\n"
               "> значения: адреса из документационных диапазонов, домены `*.example`.\n"
               "> Не используйте эти схемы как описание реального парка, пока\n"
               "> `meta.yaml → data_status` не станет `verified`.\n"
               ">\n"
               "> **This is placeholder data describing an example fleet.** Set\n"
               "> `data_status: verified` in `inventory/meta.yaml` once the inventory is real."),
    "partial": ("> [!NOTE]\n"
                "> **Данные неполные / PARTIAL DATA.** Не всё в инвентаре подтверждено\n"
                "> свежим аудитом. Смотрите [покрытие аудитом](audit-coverage.md).\n"
                ">\n"
                "> **Not everything in the inventory is confirmed by a fresh audit.**"),
    "verified": ("> [!TIP]\n"
                 "> **Данные подтверждены аудитом / VERIFIED against audit output.**"),
}


def cell(value, fallback: str = MISSING) -> str:
    """Markdown table cell that escapes pipes and marks empty values."""
    if value is None or value == "" or value == []:
        return fallback
    text = str(value).replace("|", "\\|").replace("\n", " ").strip()
    return text or fallback


def multi(value, fallback: str = MISSING) -> str:
    """Render a list as a comma-separated cell."""
    if not value:
        return fallback
    if isinstance(value, (list, tuple)):
        return cell(", ".join(str(v) for v in value))
    return cell(value)


def code(value, fallback: str = "—") -> str:
    """Inline code, safe for a table cell."""
    if value is None or value == "":
        return fallback
    return f"`{str(value).replace('|', chr(92) + '|')}`"


def yes_no(value) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "?"


def bullets(lines: list, fallback: str = "_nothing documented_") -> list:
    return lines or [f"- {fallback}"]


class DocBuilder:
    def __init__(self, inv: Inventory, audits: dict, project_root: str):
        self.inv = inv
        self.audits = audits
        self.project_root = project_root
        self.files: dict[str, str] = {}
        # %Z is locale-dependent and produces artefacts like "RTZ 2 (зима)" on
        # Windows; the numeric UTC offset is unambiguous everywhere.
        now = _dt.datetime.now().astimezone()
        offset = now.strftime("%z")
        self.generated_at = (now.strftime("%Y-%m-%d %H:%M")
                             + (f" UTC{offset[:3]}:{offset[3:]}" if offset else ""))

    # ------------------------------------------------------------ scaffolding
    def front_matter(self, title: str, extra: str = "") -> str:
        inv = self.inv
        banner = STATUS_BANNER.get(inv.data_status, STATUS_BANNER["partial"])
        stale = ""
        if inv.is_stale():
            stale = (f"\n> [!WARNING]\n> Инвентарь не обновлялся {inv.staleness_days()} дней "
                     f"(цикл проверки — {inv.meta.get('review_cycle_days')}).\n")
        lines = [
            f"# {title}",
            "",
            banner,
            stale,
            f"*Сгенерировано {self.generated_at} из `inventory/*.yaml` "
            f"(обновлено {inv.meta.get('updated', '?')}, владелец: "
            f"{inv.meta.get('owner', '?')}).*\n",
        ]
        if extra:
            lines.append(extra)
        lines.append("[← К обзору](overview.md) · [Схемы](diagrams.md) · "
                     "[Эксплуатация](operations.md)\n")
        lines.append("---\n")
        return "\n".join(lines)

    def narrative(self, name: str) -> str:
        path = os.path.join(CONTENT_DIR, f"{name}.md")
        if not os.path.isfile(path):
            return ""
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()

    def write_diagram_file(self, name: str, source: str, title: str) -> str:
        """Save a .mmd file and return a relative link to it."""
        self.diagram_files[name] = source
        return f"../diagrams/{name}.mmd"

    # ------------------------------------------------------------ pages
    def page_overview(self) -> None:
        inv = self.inv
        counts = [
            ("Серверы", len(inv.active_servers()), "servers.md"),
            ("Сервисы", len([s for s in inv.services if s.get("status") != "retired"]), "services.md"),
            ("Контейнеры", len(inv.containers), "containers.md"),
            ("Связи", len(inv.interconnects), "interconnects.md"),
            ("Клиенты", len(inv.clients), "clients.md"),
            ("Публичные порты", sum(len(inv.public_ports(s["id"])) for s in inv.active_servers()),
             "services.md"),
        ]
        table = "\n".join(f"| {name} | {count} |" for name, count, _ in counts)
        servers_table = self._servers_table()
        body = [
            self.front_matter("VPS documentation — обзор / overview"),
            self.narrative("overview"),
            "\n## Состав парка / Fleet at a glance\n",
            "| Что | Сколько |",
            "|---|---|",
            table,
            "\n## Серверы / Servers\n",
            servers_table,
            "\n## Карта связей / Topology\n",
            f"[Скачать .mmd](../diagrams/topology.mmd)\n",
            mermaid.fenced(mermaid.topology(inv)),
        ]
        self.diagram_files["topology"] = mermaid.topology(inv)
        self.files["overview.md"] = "\n".join(body)

    def _servers_table(self) -> str:
        rows = ["| Сервер | Провайдер | Роль | Критичность | Публичный IPv4 | Статус |",
                "|---|---|---|---|---|---|"]
        for server in self.inv.active_servers():
            location = (server.get("location") or {})
            where = ", ".join(x for x in (location.get("city"), location.get("country")) if x)
            rows.append(
                f"| [{cell(server['id'])}](servers.md#{self._anchor(server['id'])})"
                f" | {cell(server.get('provider'))}"
                f" | {multi(server.get('role'))}"
                f" | {cell(server.get('criticality'))}"
                f" | {code(server.get('ipv4_public'))}"
                f" | {cell(server.get('status'))} |"
            )
        return "\n".join(rows)

    @staticmethod
    def _anchor(text: str) -> str:
        """Anchor for an entity id.

        Entity sections are emitted with an explicit ``<a id="...">`` marker rather
        than relying on the heading slug, because the heading shows the human name
        while every link in the vault targets the stable id.

        The anchor is LOWERCASED. HTML fragment matching is case-sensitive, so a
        domain with an uppercase letter (`Example.COM`) would emit `id="Example.COM"`
        while a hand-written link used the lowercase form. Because the emitting side is
        `heading(..., anchor_id)`, that call goes through this method too — changing
        only the link side would break every cross-page anchor, which the link checker
        catches.
        """
        return str(text).lower()

    @classmethod
    def heading(cls, level: int, title: str, anchor_id: str = None) -> str:
        """A Markdown heading, optionally preceded by an explicit anchor."""
        hashes = "#" * level
        if not anchor_id:
            return f"\n{hashes} {title}\n"
        # An empty HTML anchor gives GitHub and Obsidian a stable link target that
        # does not depend on how the visible heading happens to be slugified.
        #
        # The id goes through _anchor() so the EMITTED id and the LINKED id cannot
        # drift apart: fragment matching is case-sensitive, and normalising one side
        # only would leave every anchor dead. `cls`, because this is a classmethod.
        return f'\n<a id="{cls._anchor(anchor_id)}"></a>\n\n{hashes} {title}\n'

    def page_servers(self) -> None:
        inv = self.inv
        body = [self.front_matter("Серверы / Servers")]

        body.append("\n## Сводка / Summary\n")
        body.append("| Сервер | Роль | Env | Критичность | CPU | RAM | Диск | Провайдер | Локация |")
        body.append("|---|---|---|---|---|---|---|---|---|")
        for server in inv.active_servers():
            resources = server.get("resources") or {}
            location = server.get("location") or {}
            where = ", ".join(x for x in (location.get("city"), location.get("country"),
                                          location.get("datacenter")) if x)
            body.append(
                f"| [{cell(server['id'])}](#{self._anchor(server['id'])})"
                f" | {multi(server.get('role'))}"
                f" | {cell(server.get('environment'))}"
                f" | {cell(server.get('criticality'))}"
                f" | {cell(resources.get('cpu_cores'))}"
                f" | {cell(resources.get('ram_gb'))} GB"
                f" | {cell(resources.get('disk_gb'))} GB"
                f" | {cell(server.get('provider'))}"
                f" | {cell(where)} |")
        body.append("\n---\n")

        for server in inv.active_servers():
            sid = server["id"]
            body.append(self.heading(2, cell(server.get('name', sid)), sid))
            body.append(f"**id:** `{sid}`\n")

            resources = server.get("resources") or {}
            os_info = server.get("os") or {}
            ssh = server.get("ssh") or {}
            backups = server.get("backups") or {}
            monitoring = server.get("monitoring") or {}
            location = server.get("location") or {}

            body.append("| Параметр | Значение |")
            body.append("|---|---|")
            details = [
                ("Провайдер / Provider", server.get("provider")),
                ("Роль / Role", ", ".join(server.get("role") or [])),
                ("Среда / Environment", server.get("environment")),
                ("Критичность / Criticality", server.get("criticality")),
                ("Статус / Status", server.get("status")),
                ("Локация / Location",
                 ", ".join(x for x in (location.get("city"), location.get("country"),
                                       location.get("datacenter")) if x)),
                ("ОС / OS", " ".join(str(x) for x in (os_info.get("distro"),
                                                      os_info.get("version")) if x)),
                ("Ядро / Kernel", os_info.get("kernel")),
                ("Архитектура / Arch", os_info.get("arch")),
                ("CPU", f"{resources.get('cpu_cores')} cores" if resources.get("cpu_cores") else None),
                ("RAM", f"{resources.get('ram_gb')} GB" if resources.get("ram_gb") else None),
                ("Диск / Disk", f"{resources.get('disk_gb')} GB" if resources.get("disk_gb") else None),
                ("IPv4", server.get("ipv4_public")),
                ("IPv6", server.get("ipv6_public")),
                ("SSH", f"{ssh.get('user')}@{sid}:{ssh.get('port')}"
                        if ssh.get("user") else None),
                ("SSH-аутентификация / auth", ssh.get("auth")),
                ("Вход через / Jump host", ssh.get("jump_host") or "напрямую / direct"),
                ("Секреты / Secrets", server.get("secrets_ref")),
                ("Мониторинг / Monitoring", monitoring.get("agent")),
                ("Проверки / Checks", ", ".join(monitoring.get("checks") or [])),
            ]
            for label, value in details:
                body.append(f"| {label} | {cell(value)} |")
            body.append("")

            body.append("\n**Сеть / Network**\n")
            body.append("| Интерфейс | Адрес | Сеть |")
            body.append("|---|---|---|")
            private = server.get("private_ips") or []
            if private:
                for entry in private:
                    network_id = entry.get("network")
                    network = inv.get("network", network_id) if network_id else None
                    label = (f"[{network_id}](networks.md#{self._anchor(network_id)})"
                             if network else cell(network_id))
                    body.append(f"| {code(entry.get('iface'))} | {code(entry.get('cidr'))} | {label} |")
            else:
                body.append(f"| {MISSING} | | |")
            body.append("")

            body.append("\n**Бэкапы / Backups**\n")
            body.append(f"- Включены / Enabled: **{yes_no(backups.get('enabled'))}**")
            body.append(f"- Куда / Target: {cell(backups.get('target'))}")
            body.append(f"- Расписание / Schedule: {cell(backups.get('schedule'))}")
            body.append(f"- Хранение / Retention: {cell(backups.get('retention'))}")
            test = backups.get("last_restore_test")
            if test:
                body.append(f"- Последняя проверка восстановления / Last restore test: **{test}**")
            else:
                body.append("- Последняя проверка восстановления: "
                            "**не проверялось / never tested** ⚠️")
            body.append("")

            body.append("\n**Сервисы на хосте / Services on this host**\n")
            services = inv.services_of(sid)
            containers = inv.containers_of(sid)
            if services:
                body.append("| Сервис | Тип | Статус | Порты | Назначение |")
                body.append("|---|---|---|---|---|")
                for service in services:
                    ports = ", ".join(
                        f"{p.get('proto')}/{p.get('port')} ({p.get('exposure')})"
                        for p in service.get("ports") or []
                    ) or "—"
                    body.append(f"| {cell(service.get('name', service['id']))}"
                                f" | {code(service.get('kind'))}"
                                f" | {cell(service.get('status'))}"
                                f" | {cell(ports)}"
                                f" | {cell(service.get('purpose'), '—')} |")
            else:
                body.append("_Сервисы не описаны / no services documented._")
            body.append("")
            if containers:
                body.append(f"Контейнеры: {len(containers)} — "
                            f"см. [Контейнеры](containers.md#{self._anchor(sid)}).")
            if server.get("notes"):
                body.append(f"\n**Заметки / Notes**\n\n> {server['notes'].strip()}")

            # Open questions are the handover value of the inventory: things the
            # audit could not settle and a human must confirm. Rendering them keeps
            # the field from being write-only.
            questions = server.get("open_questions") or []
            if questions:
                body.append("\n**Открытые вопросы / Open questions**\n")
                for question in questions:
                    body.append(f"- [ ] {question}")
                body.append("")

            body.append("\n---\n")

        if not inv.active_servers():
            body.append("\n_Серверы не описаны / no servers documented._\n")
        self.files["servers.md"] = "\n".join(body)

    def page_services(self) -> None:
        inv = self.inv
        body = [self.front_matter("Сервисы / Services")]

        body.append("\n## Все сервисы / All services\n")
        body.append("| Сервис | Хост | Тип | Статус | Порты | Наружу | Назначение |")
        body.append("|---|---|---|---|---|---|---|")
        def port_label(entry: dict) -> str:
            """One port as `proto/port`, marking a kernel-assigned range as such.

            `udp/32768-60999` is literally true for a WireGuard interface with no
            ListenPort, but in a table of open ports it reads as 28 000 open ports.
            The kernel picks ONE of them at each start, so the label says that.
            """
            proto = entry.get("proto")
            port = entry.get("port")
            if entry.get("ephemeral"):
                return f"{proto}/{port} (один порт, выбирает ядро)"
            return f"{proto}/{port}"

        for service in inv.services:
            if service.get("status") == "retired":
                continue
            ports = ", ".join(port_label(p)
                              for p in service.get("ports") or []) or "—"
            exposed = sorted({p.get("exposure", "?") for p in service.get("ports") or []})
            public = "**да / yes**" if "public" in exposed else "нет / no"
            body.append(f"| [{cell(service.get('name', service['id']))}]"
                        f"(#{self._anchor(service['id'])})"
                        f" | [{cell(service.get('server_id'))}](servers.md"
                        f"#{self._anchor(service.get('server_id', ''))})"
                        f" | {code(service.get('kind'))}"
                        f" | {cell(service.get('status'))}"
                        f" | {code(ports)}"
                        f" | {public}"
                        f" | {cell(service.get('purpose'), '—')} |")
        body.append("\n---\n")

        for server in inv.active_servers():
            services = inv.services_of(server["id"])
            if not services:
                continue
            body.append(f"\n## На хосте {cell(server['id'])}\n")
            for service in services:
                body.append(self.heading(3, cell(service.get('name', service['id'])), service['id']))
                body.append(f"`{service['id']}`\n")
                body.append(f"**Назначение / Purpose:** {cell(service.get('purpose'), '—')}\n")

                body.append("| Параметр | Значение |")
                body.append("|---|---|")
                rows = [
                    ("Хост / Host", f"[{server['id']}](servers.md#{self._anchor(server['id'])})"),
                    ("Тип / Kind", service.get("kind")),
                    ("Юнит / Unit", service.get("unit")),
                    ("Контейнер / Container", service.get("container_id")),
                    ("Статус / Status", service.get("status")),
                    ("Зависит от / Depends on", ", ".join(service.get("depends_on") or [])),
                    ("Конфигурация / Config", service.get("config_path")),
                    ("Данные / Data", ", ".join(service.get("data_paths") or [])),
                    ("Логи / Logs", ", ".join(service.get("log_paths") or [])),
                    ("Секреты / Secrets", service.get("secrets_ref")),
                    ("Документация / Docs", service.get("docs_url")),
                ]
                for label, value in rows:
                    if value:
                        body.append(f"| {label} | {cell(value)} |")
                body.append("")

                ports = service.get("ports") or []
                if ports:
                    body.append("\n**Порты / Ports**\n")
                    body.append("| Прото | Порт | Слушает / Bind | Доступ | Откуда | Назначение |")
                    body.append("|---|---|---|---|---|---|")
                    for port in ports:
                        body.append(f"| {code(port.get('proto'))}"
                                    f" | {code(port.get('port'))}"
                                    f" | {code(port.get('bind'))}"
                                    f" | {cell(port.get('exposure'))}"
                                    f" | {cell(port.get('allowed_from'), '—')}"
                                    f" | {cell(port.get('purpose'), '—')} |")
                    body.append("")

                proxy = service.get("reverse_proxy") or {}
                if proxy:
                    body.append("\n**Публикация / Exposure**\n")
                    body.append(f"- Через / Via: {cell(proxy.get('via'))}")
                    body.append(f"- Имя / Hostname: {code(proxy.get('hostname'))}")
                    body.append(f"- Путь / Path: {code(proxy.get('path'))}")
                    body.append(f"- TLS: {cell(proxy.get('tls'))}")
                    body.append("")

                backup = service.get("backup") or {}
                if backup:
                    covered = backup.get("covered")
                    mark = "✅" if covered else "⚠️"
                    body.append(f"\n**Бэкап:** {mark} "
                                f"{'покрыт / covered' if covered else 'НЕ покрыт / NOT covered'}"
                                f" — {cell(backup.get('method'), '—')} "
                                f"({cell(backup.get('schedule'), '—')})\n")

                if service.get("notes"):
                    body.append(f"\n> {service['notes'].strip()}\n")
            body.append("\n---\n")

        body.append("\n## Карта сервисов на хосте / Per-host service maps\n")
        for server in inv.active_servers():
            source = mermaid.service_map(inv, server["id"])
            body.append(f"\n### {cell(server['id'])}\n")
            body.append(f"[Скачать .mmd](../diagrams/host-{server['id']}.mmd)\n")
            body.append(mermaid.fenced(source))
            body.append("")
            self.diagram_files["host-" + server["id"]] = source

        self.files["services.md"] = "\n".join(body)

    def page_containers(self) -> None:
        inv = self.inv
        body = [self.front_matter("Контейнеры / Containers")]

        body.append("\n## Все контейнеры / All containers\n")
        if inv.containers:
            body.append("| Контейнер | Хост | Образ | Restart | Обновление | Сети | Тома | Порты |")
            body.append("|---|---|---|---|---|---|---|---|")
            for container in inv.containers:
                networks = ", ".join(n.get("name", "?") for n in container.get("networks") or [])
                volumes = len(container.get("volumes") or [])
                ports = ", ".join(f"{p.get('proto')}/{p.get('port')}"
                                  for p in container.get("ports") or []) or "—"
                body.append(f"| [{cell(container.get('name', container['id']))}]"
                            f"(#{self._anchor(container['id'])})"
                            f" | {cell(container.get('server_id'))}"
                            f" | {code(str(container.get('image', '')) + ':' + str(container.get('tag', '')))}"
                            f" | {code(container.get('restart_policy'))}"
                            f" | {cell(container.get('update_policy'))}"
                            f" | {cell(networks)}"
                            f" | {volumes or '—'}"
                            f" | {code(ports)} |")
        else:
            body.append("_Контейнеры не описаны / no containers documented._")

        body.append("\n---\n")
        for server in inv.active_servers():
            containers = inv.containers_of(server["id"])
            if not containers:
                continue
            # ЯКОРЬ, А НЕ ПРОСТО ЗАГОЛОВОК. Здесь стоял `## {id}`, у которого нет
            # <a id="..."> — и ссылки `containers.md#sid` из servers.md вели в
            # пустоту: GitHub слагифицирует заголовок по-своему, а `servers.md`
            # строит ссылку через _anchor(). Теперь обе стороны используют один
            # и тот же идентификатор, поэтому ссылка резолвится всегда.
            #
            # AN ANCHOR, NOT JUST A HEADING. This was a bare `## {id}` with no
            # <a id="...">, so the `containers.md#sid` links built in servers.md
            # pointed at nothing: GitHub slugifies the heading its own way while
            # servers.md links through _anchor(). Both sides now use the same id, so
            # the link always resolves.
            body.append(self.heading(2, cell(server["id"]), server["id"]))
            for container in containers:
                image = f"{container.get('image')}:{container.get('tag')}"
                body.append(self.heading(3, cell(container.get('name', container['id'])), container['id']))
                body.append(f"`{container['id']}` — `{image}`\n")
                body.append("| Параметр | Значение |")
                body.append("|---|---|")
                rows = [
                    ("Хост / Host", container.get("server_id")),
                    ("Образ / Image", image),
                    ("Digest", container.get("digest")),
                    ("Compose", container.get("compose_file")),
                    ("Restart policy", container.get("restart_policy")),
                    ("Обновление / Update", container.get("update_policy")),
                    ("Env из / Env from", container.get("env_from")),
                    ("Healthcheck", container.get("healthcheck")),
                    ("Зависит от / Depends on", ", ".join(container.get("depends_on") or [])),
                ]
                for label, value in rows:
                    if value:
                        body.append(f"| {label} | {cell(value)} |")
                body.append("")

                body.append("\n**Сети / Networks**\n")
                body.append("| Сеть | Режим |")
                body.append("|---|---|")
                for network in container.get("networks") or []:
                    body.append(f"| {code(network.get('name'))} | {cell(network.get('mode'))} |")
                body.append("")

                volumes = container.get("volumes") or []
                if volumes:
                    body.append("\n**Тома / Volumes** — состояние вне этих путей теряется при "
                                "пересоздании контейнера\n")
                    body.append("| На хосте / Host | В контейнере / Container | Режим |")
                    body.append("|---|---|---|")
                    for volume in volumes:
                        mode = volume.get("mode")
                        warn = " ⚠️ rw" if mode == "rw" and "docker.sock" in str(volume.get("container")) else ""
                        body.append(f"| {code(volume.get('host'))} | {code(volume.get('container'))}"
                                    f" | {cell(mode)}{warn} |")
                    body.append("")
                else:
                    body.append("\n_Тома не объявлены: контейнер считается stateless — "
                                "проверьте это утверждение._\n")

                if container.get("notes"):
                    body.append(f"\n> {container['notes'].strip()}\n")
            body.append("\n---\n")

        self.files["containers.md"] = "\n".join(body)

    def page_interconnects(self) -> None:
        inv = self.inv
        body = [self.front_matter("Связи / Interconnects")]

        body.append("\n## Все связи / All links\n")
        body.append("| id | Тип | От | К | Направление | Транспорт | Критичность |")
        body.append("|---|---|---|---|---|---|---|")
        for link in inv.interconnects:
            body.append(f"| [{code(link.get('id'))}](#{self._anchor(link.get('id', ''))})"
                        f" | {cell(link.get('type'))}"
                        f" | {cell(inv.label(link.get('from')))}"
                        f" | {cell(inv.label(link.get('to')))}"
                        f" | {code(link.get('direction'))}"
                        f" | {cell(link.get('transport'))}"
                        f" | {cell(link.get('criticality'))} |")
        body.append("\n---\n")

        for link in inv.interconnects:
            body.append(self.heading(3, cell(link.get('id')), link.get('id')))
            body.append(f"**{cell(inv.label(link.get('from')))} "
                        f"{link.get('direction', '->')} "
                        f"{cell(inv.label(link.get('to')))}**\n")
            body.append("| Параметр | Значение |")
            body.append("|---|---|")
            rows = [
                ("Тип / Type", link.get("type")),
                ("От / From", inv.label(link.get("from"))),
                ("К / To", inv.label(link.get("to"))),
                ("Направление / Direction", link.get("direction")),
                ("Транспорт / Transport", link.get("transport")),
                ("Критичность / Criticality", link.get("criticality")),
                ("Аутентификация / Auth", link.get("auth")),
                ("Конфигурация / Config", link.get("config_ref")),
            ]
            for label, value in rows:
                body.append(f"| {label} | {cell(value)} |")
            body.append(f"\n**Назначение / Purpose:** {cell(link.get('purpose'), '—')}\n")

            # TLS details, when the link has them. Self-signed panels are a real
            # operational fact: the browser warns, and the certificate cannot be
            # validated normally.
            tls = link.get("tls") or {}
            if tls:
                issuer = str(tls.get("issuer", ""))
                if "self" in issuer.lower() or tls.get("mode") == "self-signed":
                    mark = "⚠️ **самоподписанный / self-signed**"
                else:
                    mark = cell(issuer, "—")
                body.append(f"\n**TLS**\n")
                body.append(f"- Тип / Mode: {cell(tls.get('mode'))}")
                body.append(f"- Издатель / Issuer: {mark}")
                if tls.get("verified") is not None:
                    body.append(f"- Проверяется цепочкой доверия / Chain-verified: "
                                f"{yes_no(tls.get('verified'))}")
                if tls.get("note"):
                    body.append(f"- {tls['note']}")
                body.append("")

            if link.get("notes"):
                body.append(f"> {link['notes'].strip()}\n")

        body.append("\n## Диаграмма зависимостей / Dependency graph\n")
        body.append("[Скачать .mmd](../diagrams/dependencies.mmd)\n")
        body.append(mermaid.fenced(mermaid.dependencies(inv)))
        self.files["interconnects.md"] = "\n".join(body)

    def page_clients(self) -> None:
        inv = self.inv
        body = [self.front_matter("Клиенты / Clients")]

        body.append("\n## Кто подключается / Who connects\n")
        body.append("| Клиент | Тип | Доступ | ОС | Локация | Владелец |")
        body.append("|---|---|---|---|---|---|")
        for client in inv.clients:
            body.append(f"| [{cell(client.get('name', client['id']))}]"
                        f"(#{self._anchor(client['id'])})"
                        f" | {cell(client.get('type'))}"
                        f" | {cell(client.get('access_via'))}"
                        f" | {cell(client.get('os'))}"
                        f" | {cell(client.get('location'))}"
                        f" | {cell(client.get('owner'))} |")
        body.append("\n---\n")

        for client in inv.clients:
            body.append(self.heading(2, cell(client.get('name', client['id'])), client['id']))
            body.append("| Параметр | Значение |")
            body.append("|---|---|")
            rows = [
                ("Тип / Type", client.get("type")),
                ("ОС / OS", client.get("os")),
                ("Локация / Location", client.get("location")),
                ("Доступ / Access", client.get("access_via")),
                # `address` is the field clients.yaml actually uses for a tunnel
                # address on some records; `vpn_address` is the documented name.
                # Reading only the documented one printed "—" for a client whose
                # VPN address was recorded under `address`, which reads as "this
                # client has no VPN address" rather than "looked in one place".
                ("Адрес в VPN / VPN address",
                 client.get("vpn_address") or client.get("address")),
                ("Аутентификация / Auth", client.get("auth")),
                ("Владелец / Owner", client.get("owner")),
                ("Секреты / Secrets", client.get("secrets_ref")),
            ]
            for label, value in rows:
                body.append(f"| {label} | {cell(value)} |")
            body.append("")
            targets = client.get("connects_to") or []
            if targets:
                body.append("\n**Обращается к / Connects to**\n")
                for target in targets:
                    kind, _ = inv.resolve(target)
                    body.append(f"- {cell(inv.label(target))} — `{target}` _{kind}_")
            else:
                body.append(f"\n{MISSING}\n")
            if client.get("notes"):
                body.append(f"\n> {client['notes'].strip()}\n")
            body.append("\n---\n")

        body.append("\n## Схема доступа / Access diagram\n")
        body.append("[Скачать .mmd](../diagrams/client-access.mmd)\n")
        body.append(mermaid.fenced(mermaid.client_access(inv)))
        self.files["clients.md"] = "\n".join(body)

    def page_networks(self) -> None:
        inv = self.inv
        body = [self.front_matter("Сети и адресация / Networks")]
        body.append("\n## Планы адресации / Address plans\n")
        body.append("| Сеть | CIDR | Назначение | Шлюз | DNS | Участников |")
        body.append("|---|---|---|---|---|---|")
        for network in inv.networks:
            body.append(f"| [{cell(network.get('name'))}](#{self._anchor(network.get('id', ''))})"
                        f" | {code(network.get('cidr'))}"
                        f" | {cell(network.get('purpose'))}"
                        f" | {code(network.get('gateway'))}"
                        f" | {multi(network.get('dns'))}"
                        f" | {len(network.get('members') or [])} |")
        body.append("\n---\n")

        for network in inv.networks:
            body.append(self.heading(2, cell(network.get('name')), network.get('id')))
            body.append(f"`{network.get('id')}` — {code(network.get('cidr'))} "
                        f"({cell(network.get('purpose'))})\n")
            body.append("| Параметр | Значение |")
            body.append("|---|---|")
            for label, value in (("Шлюз / Gateway", network.get("gateway")),
                                 ("DNS", ", ".join(network.get("dns") or []))):
                if value:
                    body.append(f"| {label} | {cell(value)} |")
            body.append("")

            members = network.get("members") or []
            if members:
                body.append("\n**Участники / Members**\n")
                body.append("| Узел | Адрес | Что это |")
                body.append("|---|---|---|")
                for member in members:
                    reference = member.get("ref")
                    kind, entity = inv.resolve(reference)
                    label = entity.get("name", reference) if entity else reference
                    body.append(f"| {code(reference)} | {code(member.get('ip'))} | "
                                f"{cell(label, '—')} _{kind}_ |")
                body.append("")
            if network.get("notes"):
                body.append(f"> {network['notes'].strip()}\n")
            body.append("\n---\n")

        self.files["networks.md"] = "\n".join(body)

    def page_domains(self) -> None:
        inv = self.inv
        today = _dt.date.today()
        body = [self.front_matter("Домены и TLS / Domains and TLS")]
        body.append("\n## Сводка / Summary\n")
        body.append("| Домен | Резолвится в | Регистратор | DNS | Issuer | Истекает | Авто |")
        body.append("|---|---|---|---|---|---|---|")
        for domain in inv.domains:
            tls = domain.get("tls") or {}
            expires = tls.get("expires")
            mark = ""
            from inventory import parse_date
            parsed = parse_date(expires)
            if parsed:
                days = (parsed - today).days
                if days < 0:
                    mark = " ⛔"
                elif days <= 30:
                    mark = " ⚠️"
            body.append(f"| [{code(domain.get('domain'))}](#{self._anchor(domain.get('domain', ''))})"
                        f" | {cell(inv.label(domain.get('resolves_to')))}"
                        f" | {cell(domain.get('registrar'))}"
                        f" | {cell(domain.get('dns_provider'))}"
                        f" | {cell(tls.get('issuer'))}"
                        f" | {cell(expires)}{mark}"
                        f" | {yes_no(tls.get('auto_renew'))} |")
        body.append("\n---\n")

        for domain in inv.domains:
            body.append(self.heading(2, code(domain.get('domain')), domain.get('domain')))
            tls = domain.get("tls") or {}
            body.append("| Параметр | Значение |")
            body.append("|---|---|")
            rows = [
                ("Резолвится в / Resolves to", inv.label(domain.get("resolves_to"))),
                ("Регистратор / Registrar", domain.get("registrar")),
                ("DNS-провайдер / DNS provider", domain.get("dns_provider")),
                ("Issuer", tls.get("issuer")),
                ("Истекает / Expires", tls.get("expires")),
                ("Автопродление / Auto renew", yes_no(tls.get("auto_renew"))),
                ("Метод / Method", tls.get("method")),
            ]
            for label, value in rows:
                body.append(f"| {label} | {cell(value)} |")
            body.append("")
            records = domain.get("records") or []
            if records:
                body.append("\n**Записи / Records**\n")
                body.append("| Тип | Имя | Значение |")
                body.append("|---|---|---|")
                for record in records:
                    body.append(f"| {code(record.get('type'))} | {code(record.get('name'))} "
                                f"| {code(record.get('value'))} |")
                body.append("")
            if domain.get("notes"):
                body.append(f"> {domain['notes'].strip()}\n")
            body.append("\n---\n")
        self.files["domains.md"] = "\n".join(body)

    def page_audit_coverage(self) -> None:
        inv = self.inv
        body = [self.front_matter("Покрытие аудитом / Audit coverage")]
        body.append("\nЧто подтверждено реальным снятием данных с серверов, а что "
                    "существует только на бумаге.\n")
        body.append("| Сервер | Аудит снят | Коллектор | Полнота | Предупреждения |")
        body.append("|---|---|---|---|---|")
        for server in inv.active_servers():
            audit = self.audits.get(server["id"])
            if not audit:
                body.append(f"| {cell(server['id'])} | **никогда / never** | — | "
                            f"не проверено / unverified | документация не подтверждена |")
                continue
            missing = audit.get("sections_missing") or []
            warnings = audit.get("warnings") or []
            collected = (audit.get("collected_at_local") or audit.get("collected_at"))
            legacy = audit.get("format") == "legacy-audit.sh"
            if collected:
                collected_cell = cell(collected)
            else:
                collected_cell = "время неизвестно / time unknown"
            if legacy:
                completeness = "**частично / partial** — старый `audit.sh`"
            elif missing:
                completeness = f"{len(missing)} секц. нет / missing"
            else:
                completeness = "полный / complete"
            body.append(f"| {cell(server['id'])} | {collected_cell}"
                        f" | {code(audit.get('format'))}"
                        f" | {completeness}"
                        f" | {len(warnings)} |")
        body.append("\n## Схема покрытия / Coverage diagram\n")
        body.append("[Скачать .mmd](../diagrams/audit-coverage.mmd)\n")
        body.append(mermaid.fenced(mermaid.audit_coverage(inv, self.audits)))

        for server in inv.active_servers():
            audit = self.audits.get(server["id"])
            if not audit:
                continue
            facts = audit.get("facts") or {}
            body.append(f"\n## Факты по {cell(server['id'])}\n")
            listening = facts.get("listening") or []
            body.append(f"- Слушающих сокетов / listening sockets: **{len(listening)}**")
            body.append(f"- Из них доступны из интернета / world-reachable: "
                        f"**{len(facts.get('public_binds') or [])}**")
            if facts.get("docker_containers") is not None:
                body.append(f"- Контейнеров / containers: **{len(facts['docker_containers'])}**")
            if facts.get("systemd_running") is not None:
                body.append(f"- Активных юнитов systemd: **{len(facts['systemd_running'])}**")
            parsed = audit.get("parsed") or {}
            firewall = parsed.get("firewall") or {}
            body.append(f"- Файрвол / Firewall: **{cell(firewall.get('tool'), 'не обнаружен')}** "
                        f"(default deny: {yes_no(firewall.get('default_deny'))})")
            sshd = facts.get("sshd") or {}
            if sshd:
                body.append(f"- sshd: порт {code(sshd.get('port'))}, "
                            f"password auth: {code(sshd.get('password_authentication'))}, "
                            f"root login: {code(sshd.get('permit_root_login'))}")
            body.append("")

            if facts.get("public_binds"):
                body.append("\n**Доступно из интернета по факту / Actually world-reachable**\n")
                body.append("| Прото | Порт | Bind | Процесс |")
                body.append("|---|---|---|---|")
                for socket in facts["public_binds"]:
                    body.append(f"| {code(socket.get('proto'))} | {code(socket.get('port'))} "
                                f"| {code(socket.get('bind'))} | {cell(socket.get('process'), '—')} |")
                body.append("")
            if audit.get("sections_missing"):
                body.append("\n**Чего не хватает в аудите / Missing from the audit**\n")
                for section in audit["sections_missing"]:
                    body.append(f"- `{section}`")
                body.append("")
            # НЕ ПРИМЕНИМО. Секция отсутствует потому, что на хосте нет самого
            # предмета (не установлен wg или docker), а не потому что снятие
            # провалилось. Раньше такие секции попадали в «чего не хватает», и
            # страница показывала пробел у трёх полностью снятых хостов.
            #
            # NOT APPLICABLE. The section is absent because the host has no such
            # subject at all, not because collection failed. These used to be listed
            # as missing, so the page reported a gap on three complete audits.
            if audit.get("sections_not_applicable"):
                body.append("\n**Не применимо / Not applicable** "
                            "(на хосте нет предмета / the host has no such subject)\n")
                for section in audit["sections_not_applicable"]:
                    body.append(f"- `{section}`")
                body.append("")

            # ГИГИЕНА СЕКРЕТОВ В COMPOSE. Секция доказывает, лежит ли пароль в
            # docker-compose.yml открытым текстом или берётся из .env. Значения не
            # печатаются никогда — только имена ключей и вердикт, поэтому таблицу
            # можно публиковать.
            #
            # COMPOSE SECRET HYGIENE. The section proves whether a password is
            # stored in the compose file as a literal or referenced from .env. Only
            # key names and a verdict are recorded, never values, so the table is
            # safe to publish.
            hygiene = parsed.get("compose_secret_hygiene") or {}
            if hygiene.get("file_count"):
                literal = hygiene.get("secrets_literal") or 0
                variable = hygiene.get("secrets_variable") or 0
                # The verdict is NOT wrapped in bold here: the heading around it
                # already is, and nesting produced "❌ **INSECURE****" with a stray
                # run of asterisks.
                verdict = "❌ **INSECURE**" if literal else "✅ OK"
                body.append(f"\n**Секреты в compose / Compose secrets: "
                            f"{'❌ INSECURE' if literal else '✅ OK'}**\n")
                body.append(f"- Файлов проверено / files scanned: **{hygiene['file_count']}**")
                body.append(f"- Секретов в открытом виде / hardcoded literals: **{literal}**")
                body.append(f"- Через переменные / referenced as ${{VAR}}: **{variable}**")
                if hygiene.get("secrets_placeholder"):
                    body.append(f"- Заглушек / placeholders: "
                                f"**{hygiene['secrets_placeholder']}**")
                if hygiene.get("files_missing_env"):
                    body.append(f"- ⚠ **Ссылки без .env / references with no .env: "
                                f"{len(hygiene['files_missing_env'])}** — "
                                f"при восстановлении переменные развернутся в пустую строку:")
                    for path in hygiene["files_missing_env"]:
                        body.append(f"  - `{path}`")
                rows = []
                for item in hygiene.get("files") or []:
                    for secret in item.get("secrets") or []:
                        if secret.get("verdict") not in ("literal",
                                                         "literal-with-interpolation"):
                            continue
                        rows.append(f"| {code(item.get('path'))} "
                                    f"| {code(secret.get('key'))} "
                                    f"| {code(secret.get('length'), '—')} |")
                if rows:
                    body.append("")
                    body.append("| Файл | Ключ | Длина значения |")
                    body.append("|---|---|---|")
                    body.extend(rows)
                    body.append("")
                    body.append("*Значение не приводится: показано только то, что оно "
                                "записано в файле открытым текстом.*")
                body.append("")

            # ПОЛНОТА ПО СЕКЦИЯМ. `sections_missing` перечисляет только ЖЕЛАТЕЛЬНЫЕ
            # секции. Секция, которую собирают, разбирают, но нигде не упоминают,
            # не попадала ни в один отчёт — поэтому три секции маршрутизации,
            # падавшие на всех пяти хостах, остались незамеченными. Здесь
            # перечисляется всё, что коллектор вообще собирает.
            #
            # PER-SECTION PRESENCE. `sections_missing` covers the desirable sections
            # only. A section that is collected and parsed but listed nowhere was
            # reported nowhere — which is how three routing sections failed on every
            # host unnoticed. This lists everything the collector actually emits.
            found_names = set(audit.get("sections_found") or [])
            informational = [name for name in parse_audit.INFORMATIONAL_SECTIONS
                             if name in found_names]
            reported = set(parse_audit.INFORMATIONAL_SECTIONS) | set(
                parse_audit.DESIRABLE_SECTIONS)
            silent = sorted(n for n in parse_audit.PARSERS
                            if n in found_names and n not in reported)
            body.append("\n**Собранные секции / Sections collected**\n")
            body.append(f"- Всего секций в снятии / sections in the capture: "
                        f"**{len(found_names)}**")
            if informational:
                body.append(f"- Справочные / informational: "
                            f"**{len(informational)}** — "
                            + ", ".join(f"`{n}`" for n in sorted(informational)))
            if silent:
                body.append(f"- ⚠ **Разобраны, но нигде не отчитываются / parsed but "
                            f"never reported: {len(silent)}** — "
                            + ", ".join(f"`{n}`" for n in silent)
                            + ". Их падение осталось бы незамеченным.")
            body.append("")
        self.files["audit-coverage.md"] = "\n".join(body)

    def page_diagrams(self) -> None:
        """An index of every diagram, embedding only those with no other home.

        A diagram belongs on the page whose subject it illustrates — the topology on
        the overview, the per-host map on the services page, and so on — so the
        reader never has to leave the page to see the picture. This page therefore
        indexes them with links and embeds only the two that are not shown anywhere
        else. Embedding all of them here again was pure duplication: the same twelve
        pictures rendered twice in the vault.
        """
        inv = self.inv
        body = [self.front_matter("Схемы / Diagrams")]
        body.append(
            "Все схемы строятся из `inventory/*.yaml`. Каждое ребро на схеме — это "
            "запись в инвентаре, поэтому неверная схема означает неверные данные, "
            "а не ошибку рисования.\n")
        body.append(
            "Каждая схема показана на той странице, к которой относится, — чтобы не "
            "уходить с неё за картинкой. Ниже полный указатель; отдельно встроены "
            "только те две схемы, которым больше негде быть.\n")
        body.append(
            "*Each diagram is shown on the page it belongs to. This is the index; only "
            "the two diagrams with no other home are embedded here.*\n")

        # name -> (title, where it is embedded, description)
        index = [
            ("topology", "Карта парка / Fleet topology", "overview.md",
             "Хосты, VPN-сети и туннели между своими серверами. Клиентов здесь нет — "
             "они на схеме доступа."),
            ("public-exposure", "Что торчит наружу / Public exposure", None,
             "Каждый порт, доступный из интернета. Если порт здесь есть — он должен "
             "быть объяснён."),
            ("client-access", "Доступ клиентов / Client access", "clients.md",
             "Кто подключается и через какую дверь. Устройства показаны по одному."),
            ("dependencies", "Зависимости / Dependencies", "interconnects.md",
             "Что без чего не работает. Циклы запрещены и проверяются валидатором."),
            ("backups", "Бэкапы / Backups", None,
             "Куда стекаются данные и проверялось ли восстановление."),
            ("audit-coverage", "Покрытие аудитом / Audit coverage", "audit-coverage.md",
             "Где документация подтверждена реальными данными, а где нет."),
        ]

        embedded_elsewhere: list = []
        for name, title, home, description in index:
            source = mermaid.audit_coverage(inv, self.audits) if name == "audit-coverage" \
                else getattr(mermaid, name.replace("-", "_"))(inv)
            self.diagram_files[name] = source
            line = f"- **{title}** — {description}"
            if home:
                line += f" → [{home}]({home})"
                embedded_elsewhere.append(name)
            body.append(line)
        for server in inv.active_servers():
            name = "host-" + server["id"]
            source = mermaid.service_map(inv, server["id"])
            self.diagram_files[name] = source
            body.append(f"- **Сервисы на {cell(server['id'])}** — карта сервисов и "
                        f"контейнеров хоста → [services.md](services.md"
                        f"#{self._anchor(server['id'])})")
            embedded_elsewhere.append(name)
        body.append("")

        body.append("\n## Схемы без отдельной страницы / Diagrams shown only here\n")
        for name, title, home, description in index:
            if home:
                continue
            body.append(f"\n### {title}\n")
            body.append(f"{description}\n")
            body.append(f"[Скачать .mmd](../diagrams/{name}.mmd)\n")
            body.append(mermaid.fenced(self.diagram_files[name]))
            body.append("")

        body.append("\n## Все файлы / All files\n")
        body.append("| Схема | Файл | Показана на |")
        body.append("|---|---|---|")
        for name, title, home, _ in index:
            body.append(f"| {title} | [`{name}.mmd`](../diagrams/{name}.mmd) "
                        f"| {'[' + home + '](' + home + ')' if home else '**здесь / here**'} |")
        for server in inv.active_servers():
            name = "host-" + server["id"]
            body.append(f"| Сервисы на {cell(server['id'])} "
                        f"| [`{name}.mmd`](../diagrams/{name}.mmd) "
                        f"| [services.md](services.md) |")
        self.files["diagrams.md"] = "\n".join(body)

    def page_operations(self) -> None:
        self.files["operations.md"] = (
            self.front_matter("Эксплуатация / Operations")
            + "\n" + self.narrative("operations")
        )

    def page_audit(self) -> None:
        self.files["audit.md"] = (
            self.front_matter("Сбор данных / Data collection")
            + "\n" + self.narrative("audit")
        )

    def page_backups(self) -> None:
        """Backup targets and the per-host gap between intent and reality.

        This page exists because the single most important fact about the fleet's
        backups was invisible: five hosts state enabled: false and a target now
        exists, so the reader needs both in one place — what storage is available and
        what is actually copied to it (nothing, yet).
        """
        inv = self.inv
        body = [self.front_matter("Бэкапы / Backups")]

        body.append("## Цели / Targets\n")
        if not inv.backups:
            body.append("Цели резервного копирования не описаны в "
                        "inventory/backups.yaml.\n")
        for target in inv.backups:
            body.append(f"### {cell(target.get('name', target['id']))}\n")
            body.append(f"- Тип / Type: **{cell(target.get('type'))}**")
            if target.get("host"):
                body.append(f"- Адрес / Host: {cell(target.get('host'))}"
                            f"{':' + str(target.get('port')) if target.get('port') else ''}")
            body.append(f"- Объём / Capacity: **{target.get('capacity_gb', '?')} ГБ**")
            body.append(f"- Секреты / Credentials: {cell(target.get('credentials_ref'))}\n")
            if target.get("notes"):
                body.append(cell(target["notes"]))
                body.append("")

        body.append("\n## Состояние по хостам / Per-host state\n")
        body.append("| Хост | Бэкап включён | Куда | Расписание | Проверка восстановления |")
        body.append("|---|---|---|---|---|")
        for server in inv.active_servers():
            b = server.get("backups") or {}
            body.append(
                f"| {cell(server['id'])} | {yes_no(b.get('enabled'))} "
                # ONLY target_ref is a destination. The `target` field holds free prose
                # ("Работающего бэкапа нет…"), which is an explanation, not a place —
                # putting it in a "Куда / Where" column states a destination that does
                # not exist. That prose renders on the servers page instead. Falling
                # back to a literal dash makes "nowhere" visible rather than masking it.
                f"| {cell(b.get('target_ref') or '— нет цели / no target')} "
                f"| {cell(b.get('schedule') or '—')} "
                f"| {cell(b.get('last_restore_test') or '**никогда**')} |")
        body.append("")

        body.append("\n## Что это значит / What this means\n")
        active = inv.active_servers()
        backed_up = [s for s in active
                     if isinstance(s.get("backups"), dict)
                     and s["backups"].get("enabled")]
        body.append(f"Хостов в эксплуатации: **{len(active)}**. "
                    f"С включённым бэкапом: **{len(backed_up)}**.\n")
        if len(backed_up) < len(active):
            body.append(
                "Пока цель не подключена, потеря диска означает потерю всего, что "
                "нельзя поставить заново из пакетов: приватные ключи WireGuard и "
                "AmneziaWG, база и сертификаты Phobos, настройки AdGuard, "
                "docker-compose.yml и .env с токенами. Именно они и должны "
                "копироваться первыми.\n")
        body.append("**Кэш торрентов (TorrServer) копировать не нужно** — он "
                    "восстанавливается загрузкой заново и занимает гигабайты.\n")

        # ФОРМАТ АРХИВА И ЧТО ИЗМЕНИЛОСЬ. Страница обязана сказать, что старые
        # архивы больше не читаются: иначе оператор узнает об этом в момент
        # восстановления, когда отказывает единственная копия.
        #
        # THE ARCHIVE FORMAT AND WHAT CHANGED. The page must state that older
        # archives are no longer readable: otherwise the operator discovers it during
        # a restore, when the only copy fails.
        body.append("\n## Формат архива / Archive format\n")
        body.append("Бэкап шифруется на хосте открытым ключом и только потом "
                    "отправляется в S3 по HTTPS. Схема — encrypt-then-MAC: данные "
                    "шифрует AES-256-CBC, а поверх заголовка и шифротекста "
                    "считается HMAC-SHA256. Тег проверяется **до** расшифровки, "
                    "поэтому подмена по дороге отвергается, не доходя до AES.\n")
        body.append("| Параметр | Значение |")
        body.append("|---|---|")
        body.append("| Мастер-секрет | 64 байта: 32 ключ AES + 32 ключ HMAC |")
        body.append("| Обёртка ключа | RSA-4096-OAEP-SHA256 |")
        body.append("| Шифр данных | AES-256-CBC, PKCS#7 |")
        body.append("| Аутентификация | HMAC-SHA256, 32 байта в конце файла |")
        body.append("")
        body.append("> [!IMPORTANT]")
        body.append("> **Совместимость с v1 удалена.** Архивы, снятые до версии 1.5.0, "
                    "не содержат HMAC: повреждение шифротекста в них не "
                    "обнаруживается, и восстановление молча вернуло бы неверные "
                    "данные. Такие архивы **не читаются** — ни `secure_backup.sh`, "
                    "ни `decrypt_backup.py`, и флага для их включения нет: "
                    "переключатель был бы ровно той дырой, которую он закрывает.")
        body.append(">")
        body.append("> Такой архив нужно **переснять текущей версией**. Признак: "
                    "развёрнутый мастер-ключ длиной 32 байта вместо 64.\n")
        body.append("> **v1 compatibility has been removed.** Archives taken before "
                    "1.5.0 carry no HMAC, so corruption in them cannot be detected. "
                    "They are refused rather than silently restored; re-take them "
                    "with the current version.\n")

        self.files["backups.md"] = "\n".join(body)

    def page_components(self) -> None:
        self.files["components.md"] = (
            self.front_matter("Внешние компоненты / Third-party components")
            + "\n" + self.narrative("components")
        )

    def page_viewer(self) -> None:
        self.files["viewer.md"] = (
            self.front_matter("Локальный просмотр / Local viewer")
            + "\n" + self.narrative("viewer")
        )

    def page_index(self) -> None:
        self.files["index.md"] = self.front_matter("VPS documentation") + "\n" + (
            self.narrative("overview")
        ) + "\n\n---\n\nСм. [обзор](overview.md).\n"

    # ------------------------------------------------------------ build
    def build(self) -> dict:
        self.diagram_files: dict[str, str] = {}
        self.page_overview()
        self.page_servers()
        self.page_services()
        self.page_containers()
        self.page_interconnects()
        self.page_clients()
        self.page_networks()
        self.page_domains()
        self.page_audit_coverage()
        self.page_diagrams()
        self.page_operations()
        self.page_audit()
        self.page_backups()
        self.page_components()
        self.page_viewer()
        self.page_index()
        return {"docs": self.files, "diagrams": self.diagram_files}


# ------------------------------------------------------------------ main

def load_audits(parsed_dir: str) -> dict:
    audits = {}
    for path in sorted(glob.glob(os.path.join(parsed_dir, "*.json"))):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            continue
        audits[data.get("host") or os.path.basename(path)] = data
    return audits


def write_outputs(result: dict, docs_dir: str, diagrams_dir: str) -> list:
    written = []
    os.makedirs(docs_dir, exist_ok=True)
    os.makedirs(diagrams_dir, exist_ok=True)
    for name, content in sorted(result["docs"].items()):
        path = os.path.join(docs_dir, name)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        written.append(path)
    for name, content in sorted(result["diagrams"].items()):
        path = os.path.join(diagrams_dir, f"{name}.mmd")
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        written.append(path)

    # REMOVE generated diagrams that are no longer produced. Four `host-vps-*` files
    # from an earlier sample inventory lingered after those hosts left the inventory:
    # the build only writes, never deletes, so they survived every rebuild and the
    # test suite kept linting them — reporting collisions in diagrams that no longer
    # described anything. Only files matching the generated header are removed, so a
    # hand-written .mmd in this directory is never touched.
    expected = {f"{name}.mmd" for name in result["diagrams"]}
    removed = []
    for entry in sorted(os.listdir(diagrams_dir)):
        if not entry.endswith(".mmd") or entry in expected:
            continue
        path = os.path.join(diagrams_dir, entry)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                head = handle.read(200)
        except OSError:
            continue
        if head.startswith("%% GENERATED by tools/build_docs.py"):
            os.remove(path)
            removed.append(path)
    if removed:
        print(f"removed {len(removed)} stale diagram(s): "
              f"{', '.join(os.path.basename(p) for p in removed)}")
    return written


def check_comparable(text: str) -> str:
    """A generated page with its generation-timestamp line removed.

    КАЖДАЯ СТРАНИЦА НЕСЁТ ОТМЕТКУ ВРЕМЕНИ, поэтому побайтовое сравнение не могло
    пройти НИКОГДА: `--check` запускали в 18:14, а файл был собран в 10:18, и все
    16 страниц объявлялись устаревшими. В результате проверка была бесполезной —
    она не отличала реальное расхождение от собственной метки, и настоящая правка
    в документах тонула в этом шуме.

    Строка «Сгенерировано …» — единственное недетерминированное содержимое, поэтому
    именно она исключается. Всё остальное сравнивается байт в байт, так что
    изменения в инвентаре, парсере или шаблонах по-прежнему обнаруживаются.

    EVERY page carries a timestamp, so a byte-for-byte comparison could NEVER pass:
    `--check` ran at 18:14 against files built at 10:18 and declared all 16 pages
    stale, making the check useless — it could not tell a real change from its own
    marker. Only the "Сгенерировано …" line is excluded; everything else is still
    compared byte for byte.

    Module-level rather than nested inside `main()` so the behaviour can be tested
    directly: a helper that only exists during one CLI call cannot be unit-tested,
    and this one is the whole difference between a working and a useless CI check.
    """
    return "\n".join(line for line in text.split("\n")
                     if GENERATED_MARKER not in line)


def _matches(path: str, content: str) -> bool:
    """True when the file holds `content` apart from the timestamp line.

    The handle is closed explicitly rather than left to the garbage collector: this
    loop runs over every page and diagram, and a leaked handle per file is avoidable
    noise on Windows, where an open handle can also block the subsequent rewrite.
    """
    if not os.path.isfile(path):
        return False
    with open(path, "r", encoding="utf-8") as handle:
        return check_comparable(handle.read()) == check_comparable(content)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Generate VPS documentation from the inventory.")
    parser.add_argument("--inventory")
    parser.add_argument("--parsed")
    parser.add_argument("--strict", action="store_true",
                        help="refuse to build from sample data")
    parser.add_argument("--check", action="store_true",
                        help="verify the generated files are up to date; write nothing")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    project_root = os.path.abspath(os.path.join(HERE, ".."))
    inventory_dir = args.inventory or os.path.join(project_root, "inventory")
    parsed_dir = args.parsed or os.path.join(project_root, "audit-raw", "parsed")
    docs_dir = os.path.join(project_root, "docs")
    diagrams_dir = os.path.join(project_root, "diagrams")

    try:
        inv = Inventory(inventory_dir)
    except InventoryError as exc:
        print(f"cannot load inventory: {exc}", file=sys.stderr)
        return 2

    if args.strict and inv.data_status != "verified":
        print(f"refusing to build: data_status is '{inv.data_status}', not 'verified'",
              file=sys.stderr)
        return 3

    audits = load_audits(parsed_dir)
    result = DocBuilder(inv, audits, project_root).build()

    if args.check:
        # КАЖДАЯ СТРАНИЦА НЕСЁТ ОТМЕТКУ ВРЕМЕНИ, поэтому побайтовое сравнение не
        # могло пройти НИКОГДА: `--check` запускали в 18:14, а файл был собран в
        # 10:18, и все 16 страниц объявлялись устаревшими. В результате проверка
        # была бесполезной — она не отличала реальное расхождение от собственной
        # метки, и настоящая правка в документах тонула в этом шуме.
        #
        # The comparison lives in `check_comparable()` / `_matches()` above, at
        # module level, so it is directly testable. Only the "Сгенерировано …" line
        # is excluded; everything else is compared byte for byte.
        stale = []

        stale = []
        for name, content in result["docs"].items():
            path = os.path.join(docs_dir, name)
            if not _matches(path, content):
                stale.append(os.path.relpath(path, project_root))
        for name, content in result["diagrams"].items():
            path = os.path.join(diagrams_dir, f"{name}.mmd")
            if not _matches(path, content):
                stale.append(os.path.relpath(path, project_root))
        if stale:
            print("generated files are out of date; run tools/build_docs.py:")
            for path in stale:
                print(f"  - {path}")
            return 1
        if not args.quiet:
            print(f"all {len(result['docs'])} pages and "
                  f"{len(result['diagrams'])} diagrams are up to date")
        return 0

    written = write_outputs(result, docs_dir, diagrams_dir)
    if not args.quiet:
        print(f"wrote {len(result['docs'])} pages to docs/")
        print(f"wrote {len(result['diagrams'])} diagrams to diagrams/")
        for path in written:
            if path.endswith(".md"):
                print(f"  {os.path.relpath(path, project_root)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
