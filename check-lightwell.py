#!/usr/bin/env python3
"""Genera un report Markdown per Maven upstream e Red Hat Lightwell."""

import argparse
from datetime import datetime
from functools import lru_cache
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

OSV_API = "https://api.osv.dev/v1/query"
MAVEN_REPO = "https://repo.maven.apache.org/maven2"
MAVEN_SEARCH = "https://search.maven.org/solrsearch/select"
MAVEN = "Maven"
LIGHTWELL = "Red Hat Lightwell:Maven"
USER_AGENT = "maven-osv-lightwell-check/1.0"
TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
GROUP = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def parse_line(line):
    parts = [part.strip() for part in line.split(":")]
    if len(parts) == 1 and TOKEN.fullmatch(parts[0]):
        return "artifact", "", parts[0], None
    if len(parts) not in (2, 3) or not GROUP.fullmatch(parts[0]):
        raise ValueError("usa artifactId, groupId:artifactId[:versione] o groupId:*")
    group, artifact = parts[:2]
    if len(parts) == 2 and artifact.endswith("*"):
        prefix = artifact[:-1]
        if not prefix or TOKEN.fullmatch(prefix):
            return "group", group, prefix, None
    if not TOKEN.fullmatch(artifact):
        raise ValueError("artifactId non valido; wildcard ammessa solo senza versione")
    version = parts[2] if len(parts) == 3 else None
    if version is not None and not VERSION.fullmatch(version):
        raise ValueError("specifica una versione singola, non un intervallo")
    if version and "rhlw" in version.lower():
        raise ValueError("specifica la versione Maven upstream, non una build Lightwell")
    return "exact", group, artifact, version


def request_json(url, payload=None):
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    with urlopen(Request(url, data=data, headers=headers), timeout=30) as response:
        result = json.load(response)
    if not isinstance(result, dict):
        raise ValueError("risposta JSON inattesa")
    return result


class MavenDirectoryParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.entries = set()

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href") or ""
        if href.endswith("/") and TOKEN.fullmatch(href[:-1]):
            self.entries.add(href[:-1])


@lru_cache(maxsize=256)
def discover(mode, group, artifact):
    if mode == "group":
        group_path = "/".join(quote(part, safe="") for part in group.split("."))
        base_url = f"{MAVEN_REPO}/{group_path}/"
        headers = {"User-Agent": USER_AGENT}
        try:
            with urlopen(Request(base_url, headers=headers), timeout=30) as response:
                listing = response.read().decode("utf-8")
        except HTTPError as exc:
            if exc.code == 404:
                return []
            raise

        parser = MavenDirectoryParser()
        parser.feed(listing)
        parser.close()
        names = []
        for candidate in sorted(parser.entries):
            if not candidate.startswith(artifact):
                continue
            # I sottogruppi non hanno metadati di artefatto a questo livello.
            metadata_url = f"{base_url}{quote(candidate, safe='')}/maven-metadata.xml"
            try:
                with urlopen(Request(metadata_url, headers=headers), timeout=30):
                    names.append(f"{group}:{candidate}")
            except HTTPError as exc:
                if exc.code != 404:
                    raise
        return names

    # L'indice di ricerca serve solo per i nomi senza groupId.
    found = set()
    start = 0
    while True:
        params = urlencode({"q": f'a:"{artifact}"', "rows": 100, "start": start, "wt": "json"})
        page = request_json(f"{MAVEN_SEARCH}?{params}")["response"]
        docs = page["docs"]
        if page["start"] != start:
            raise ValueError("paginazione Maven Central incoerente")
        found.update(f"{doc['g']}:{doc['a']}" for doc in docs if doc["a"] == artifact)
        start += len(docs)
        if start >= page["numFound"]:
            return sorted(found)
        if not docs:
            raise ValueError("paginazione Maven Central incompleta")


@lru_cache(maxsize=2048)
def osv_query(ecosystem, name, version=None):
    payload = {"package": {"name": name, "ecosystem": ecosystem}}
    if version is not None:
        payload["version"] = version
    records = {}
    tokens = set()
    while True:
        page = request_json(OSV_API, payload)
        if "code" in page or "error" in page:
            raise ValueError("errore restituito da OSV")
        for advisory in page.get("vulns", []):
            if not advisory.get("withdrawn"):
                records[advisory["id"]] = advisory
        token = page.get("next_page_token")
        if not token:
            return list(records.values())
        if token in tokens:
            raise ValueError("paginazione OSV interrotta: token ripetuto")
        tokens.add(token)
        payload["page_token"] = token


def advisory_rows(ecosystem, name, version):
    records = osv_query(ecosystem, name, version if ecosystem == MAVEN else None)
    rows = set()
    for advisory in records:
        advisory_id = advisory["id"]
        ids = {advisory_id, *advisory.get("aliases", []), *advisory.get("upstream", [])}
        cves = ", ".join(sorted(x for x in ids if CVE.fullmatch(x))) or "-"
        for affected in advisory.get("affected", []):
            pkg = affected.get("package", {})
            if (pkg.get("ecosystem"), pkg.get("name")) != (ecosystem, name):
                continue
            fixes = {
                event["fixed"]
                for r in affected.get("ranges", []) if r.get("type") in ("ECOSYSTEM", "SEMVER")
                for event in r.get("events", []) if event.get("fixed")
            }
            base = "-"
            if ecosystem == LIGHTWELL:
                meta = affected.get("database_specific", {}).get("lightwell", {})
                base = meta.get("backport_base_version") or "-"
                if version is not None and base != version:
                    continue
                if meta.get("remediated_version"):
                    fixes = {meta["remediated_version"]}
            rows.add((advisory_id, cves, base, ", ".join(sorted(fixes)) or "-"))
    return sorted(rows)


def cell(value):
    return str(value).replace("|", "&#124;").replace("<", "&lt;").replace("\n", " ").replace("\r", " ")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("librerie.txt"))
    parser.add_argument("--output", type=Path, default=Path("report.md"))
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        parser.error("input e output devono essere file diversi")
    try:
        source = args.input.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        print(f"Input non leggibile: {exc}", file=sys.stderr)
        return 2

    lines = [
        "# Vulnerabilità Maven e backport Red Hat Lightwell",
        "", f"Generato: {datetime.now().astimezone().isoformat(timespec='seconds')}", "",
        "Senza versione: catalogo, non verifica di una release installata.",
        "Lightwell: corrispondenza esatta con la base del backport, non verifica di accesso al pacchetto.",
        "Le versioni fixed Maven sono limiti riportati dall'advisory, non una raccomandazione di upgrade.",
        "Nessun risultato non equivale ad assenza di vulnerabilità.", "",
        "| Libreria o input | Versione | Fonte | Esito | Advisory | CVE | Base backport | Versioni fixed |",
        "|---|---|---|---|---|---|---|---|",
    ]

    def row(*values):
        lines.append("| " + " | ".join(map(cell, values)) + " |")

    seen = set()
    incomplete = False
    has_input = False
    errors = (URLError, OSError, ValueError, KeyError, TypeError)
    for number, raw in enumerate(source.splitlines(), 1):
        text = raw.split("#", 1)[0].strip()
        if not text:
            continue
        has_input = True
        try:
            mode, group, artifact, version = parse_line(text)
            names = [f"{group}:{artifact}"] if mode == "exact" else discover(mode, group, artifact)
        except errors as exc:
            row(f"Riga {number}: {text}", "-", "Input/ricerca", f"Non verificato: {exc}", "-", "-", "-", "-")
            incomplete = True
            continue
        if not names or (mode == "artifact" and len(names) != 1):
            reason = "ArtifactId ambiguo: " + ", ".join(names) if names else "Nessuna coordinata in Maven Central"
            row(text, "-", "Maven Central", reason, "-", "-", "-", "-")
            incomplete = True
            continue
        for name in names:
            if (name, version) in seen:
                continue
            seen.add((name, version))
            print(f"Controllo {name} ({version or 'catalogo'})...", flush=True)
            for ecosystem in (MAVEN, LIGHTWELL):
                label = version or "Catalogo"
                try:
                    records = advisory_rows(ecosystem, name, version)
                except errors as exc:
                    row(name, label, ecosystem, f"Non verificato: {exc}", "-", "-", "-", "-")
                    incomplete = True
                    continue
                if not records:
                    status = "Nessun backport trovato per questa base" if ecosystem == LIGHTWELL and version else "Nessun advisory trovato"
                    row(name, label, ecosystem, status, "-", "-", "-", "-")
                for aid, cves, base, fixed in records:
                    if ecosystem == MAVEN:
                        status = "Versione segnalata da OSV" if version else "Advisory di catalogo"
                    else:
                        status = "Backport pubblicato" if fixed != "-" else "Advisory senza versione fixed"
                    link = f"[{aid}](https://osv.dev/vulnerability/{quote(aid, safe='')})"
                    row(name, label, ecosystem, status, link, cves, base, fixed)
    if not has_input:
        print("Nessuna libreria da verificare nel file di input.", file=sys.stderr)
        return 2
    if incomplete:
        lines.extend(["", "**Verifica parziale:** controllare le righe non risolte o non verificate."])
    try:
        args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"Report non scrivibile: {exc}", file=sys.stderr)
        return 2
    print(f"Report salvato in {args.output}")
    return 1 if incomplete else 0


if __name__ == "__main__":
    sys.exit(main())
