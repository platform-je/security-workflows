#!/usr/bin/env python3
"""Bloquea un PR cuando empeora la imagen base de algún Dockerfile.

Para cada Dockerfile del repo compara la imagen base de la última etapa en el
PR contra la de la rama base. Si cambió, escanea ambas con Snyk Container y
falla cuando el PR tiene más vulnerabilidades críticas o altas que antes. Un
Dockerfile nuevo se compara contra cero.
"""
import json
import os
import re
import subprocess
import sys

from report import COMMENT_ROWS, SEVERITIES, SUMMARY_ROWS, count, emit_comment, new_vulns, publish

IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$")
ARG_RE = re.compile(r"\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)")


def is_dockerfile(path):
    name = os.path.basename(path).lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def final_base_image(text):
    """Imagen base de la última etapa, o None si no hay una que se pueda escanear."""
    args, stages, image = {}, {}, None
    for raw in text.splitlines():
        parts = raw.strip().split()
        if not parts:
            continue
        instruction = parts[0].upper()
        if instruction == "ARG" and image is None and len(parts) > 1:
            name, _, default = parts[1].partition("=")
            args[name] = default.strip("\"'")
        elif instruction == "FROM":
            tokens = [p for p in parts[1:] if not p.startswith("--")]
            if not tokens:
                continue

            def expand(match):
                name = match.group(1) or match.group(3)
                return args.get(name) or match.group(2) or match.group(0)

            image = ARG_RE.sub(expand, tokens[0])
            # Una etapa puede partir de otra etapa anterior: se hereda su imagen.
            image = stages.get(image.lower(), image)
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stages[tokens[2].lower()] = image
    if image is None or image.lower() == "scratch" or not IMAGE_RE.match(image):
        return None
    return image


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True)


def parse_snyk(data):
    """Vulnerabilidades únicas críticas y altas de un resultado de `snyk container test --json`."""
    unique = {}
    for vuln in data["vulnerabilities"]:
        if vuln.get("severity") in SEVERITIES and vuln["id"] not in unique:
            cves = (vuln.get("identifiers") or {}).get("CVE") or []
            unique[vuln["id"]] = {
                "key": vuln["id"],
                "severity": vuln["severity"],
                "id": cves[0] if cves else vuln["id"],
                "url": f"https://security.snyk.io/vuln/{vuln['id']}",
                "title": vuln.get("title"),
                "package": vuln.get("packageName") or vuln.get("name") or "",
                "version": vuln.get("version"),
                "fixed": vuln.get("nearestFixedInVersion") or ", ".join(vuln.get("fixedIn") or []),
            }
    return list(unique.values())


def scan(image, cache={}):
    """Vulnerabilidades críticas y altas del sistema operativo de la imagen."""
    if image not in cache:
        result = subprocess.run(
            ["snyk", "container", "test", image, "--json", "--exclude-app-vulns"],
            capture_output=True, text=True,
        )
        try:
            data = json.loads(result.stdout)
        except ValueError:
            data = {"error": (result.stderr or result.stdout).strip()[:500]}
        if result.returncode not in (0, 1) or "vulnerabilities" not in data:
            raise RuntimeError(f"Snyk no pudo escanear {image}: {data.get('error', 'sin detalle')}")
        cache[image] = parse_snyk(data)
    return cache[image]


def render(results, limit, collapsed):
    lines = []
    for path, change, verdict, introduced in results:
        lines.append(f"- `{path}`: {change}. **{verdict}**")
        lines += new_vulns(introduced, limit, collapsed)
    return lines or ["El repo no tiene Dockerfiles; no hay nada que escanear."]


def main():
    base_sha = os.environ.get("BASE_SHA", "")
    dockerfiles = [p for p in git("ls-files").stdout.splitlines() if is_dockerfile(p)]
    results, failed = [], False

    for path in dockerfiles:
        with open(path, encoding="utf-8", errors="replace") as handle:
            head_image = final_base_image(handle.read())
        before = git("show", f"{base_sha}:{path}") if base_sha else None
        base_image = final_base_image(before.stdout) if before and before.returncode == 0 else None

        if head_image is None:
            results.append((path, "sin imagen base escaneable", "Omitido", []))
            continue
        if head_image == base_image:
            results.append((path, f"imagen base sin cambios (`{head_image}`)", "Pasa", []))
            continue
        change = f"`{base_image}` → `{head_image}`" if base_image else f"Dockerfile nuevo con `{head_image}`"

        if not os.environ.get("SNYK_TOKEN"):
            print(f"::error file={path}::Falta el secret SNYK_TOKEN para escanear {head_image}")
            results.append((path, change, "Falla: sin token de Snyk", []))
            failed = True
            continue
        try:
            head = scan(head_image)
            base = scan(base_image) if base_image else []
        except RuntimeError as error:
            print(f"::error file={path}::{error}")
            results.append((path, change, "Falla: error al escanear", []))
            failed = True
            continue

        before_count, after_count = count(base), count(head)
        detail = ", ".join(f"{label} {before_count[s]} → {after_count[s]}"
                           for s, label in zip(SEVERITIES, ("críticas", "altas")))
        known = {v["key"] for v in base}
        introduced = [v for v in head if v["key"] not in known]
        if any(after_count[s] > before_count[s] for s in SEVERITIES):
            print(f"::error file={path}::{head_image} empeora la imagen base ({detail})")
            results.append((path, change, f"Falla: {detail}", introduced))
            failed = True
        else:
            results.append((path, change, f"Pasa: {detail}", []))

    verdict = "falla" if failed else "pasa"
    publish([f"## Imagen base, sin construir (Snyk): {verdict}", "", *render(results, SUMMARY_ROWS, True)])
    emit_comment([f"### Imagen base, sin construir (Snyk): {verdict}", "", *render(results, COMMENT_ROWS, False)])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
