#!/usr/bin/env python3
"""Bloquea un PR cuando la imagen construida empeora, e informa qué layer aporta cada vulnerabilidad.

Para cada Dockerfile cuyo contexto de build cambió en el PR construye la imagen
de la rama base y la del PR, las escanea con Trivy y separa las vulnerabilidades
críticas y altas entre la imagen base y los layers que agrega el Dockerfile.
Falla cuando alguno de los dos grupos tiene más críticas o altas que antes. Un
Dockerfile nuevo se compara contra cero.
"""
import json
import os
import subprocess
import sys
import tempfile

from base_image_scan import final_base_image, git, is_dockerfile
from report import COMMENT_ROWS, SEVERITIES, SUMMARY_ROWS, count, emit_comment, new_vulns, publish

BUILD_TIMEOUT = 900
SCAN_TIMEOUT = 900
GROUPS = {"base": "Imagen base", "layers": "Layers del Dockerfile"}
EMPTY = {"vulns": {}, "classified": True}


def run(command, timeout=None, stdin=None):
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout, input=stdin)


def build(dockerfile, context, tag):
    """Construye la imagen. Devuelve None si quedó lista, o el motivo del fallo."""
    try:
        result = run(["docker", "build", "--quiet", "--file", dockerfile, "--tag", tag, context], BUILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "el build superó el tiempo límite"
    if result.returncode == 0:
        return None
    return (result.stderr.strip().splitlines() or ["sin detalle"])[-1][:300]


def base_layer_ids(image, tag):
    """Layers de la imagen base, obtenidos con un build vacío que reutiliza la caché del build real."""
    if not image or run(["docker", "build", "--quiet", "--tag", tag, "-"], BUILD_TIMEOUT, f"FROM {image}\n").returncode:
        return []
    inspect = run(["docker", "image", "inspect", tag, "--format", "{{json .RootFS.Layers}}"])
    return json.loads(inspect.stdout) if inspect.returncode == 0 else []


def scan(tag):
    with tempfile.NamedTemporaryFile(suffix=".json") as output:
        result = run(
            ["trivy", "image", "--image-src", "docker", "--format", "json", "--scanners", "vuln",
             "--severity", "CRITICAL,HIGH", "--quiet", "--output", output.name, tag],
            SCAN_TIMEOUT,
        )
        if result.returncode != 0:
            raise RuntimeError(f"Trivy no pudo escanear {tag}: {result.stderr.strip()[-300:]}")
        return json.load(output)


def instruction(created_by):
    """Deja la instrucción del Dockerfile legible para la tabla."""
    text = created_by.replace("/bin/sh -c #(nop) ", "").replace("/bin/sh -c ", "").replace("# buildkit", "")
    text = " ".join(text.split())
    return text if len(text) <= 90 else text[:87] + "..."


def analyze(report, base_ids):
    """Vulnerabilidades por origen: imagen base o layer que agrega el Dockerfile.

    Un CVE que afecta a varios paquetes cuenta una sola vez dentro de cada origen,
    igual que Amazon Inspector, que genera un hallazgo por CVE y no por paquete.
    """
    metadata = report.get("Metadata") or {}
    diff_ids = metadata.get("DiffIDs") or []
    history = [h.get("created_by", "") for h in (metadata.get("ImageConfig") or {}).get("history", [])
               if not h.get("empty_layer")]
    created_by = dict(zip(diff_ids, history)) if len(history) == len(diff_ids) else {}
    # La imagen base solo se reconoce si sus layers son el comienzo exacto de la imagen construida.
    is_prefix = bool(base_ids) and diff_ids[:len(base_ids)] == base_ids
    base = set(base_ids) if is_prefix else set()

    vulns = {}
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            layer = (vuln.get("Layer") or {}).get("DiffID")
            group = "base" if layer in base else "layers"
            origin = GROUPS["base"] if group == "base" else (
                f"`{instruction(created_by.get(layer, ''))}`" if created_by.get(layer) else "layer sin instrucción conocida")
            record = vulns.setdefault((group, vuln["VulnerabilityID"]), {
                "group": group,
                "severity": vuln["Severity"].lower(),
                "id": vuln["VulnerabilityID"],
                "url": vuln.get("PrimaryURL"),
                "title": vuln.get("Title"),
                "packages": [],
                "version": vuln.get("InstalledVersion"),
                "fixed": vuln.get("FixedVersion"),
                "origin": origin,
            })
            if vuln["PkgName"] not in record["packages"]:
                record["packages"].append(vuln["PkgName"])
    for record in vulns.values():
        names = record["packages"]
        record["package"] = ", ".join(names[:2]) + (f" +{len(names) - 2}" if len(names) > 2 else "")
    return {"vulns": vulns, "classified": is_prefix}


def group_count(analysis, group):
    return count([v for v in analysis["vulns"].values() if v["group"] == group])


def worse(before, after):
    labels = {"critical": "críticas", "high": "altas"}
    return [f"{GROUPS[g].lower()}: {labels[s]} {group_count(before, g)[s]} → {group_count(after, g)[s]}"
            for g in GROUPS for s in SEVERITIES if group_count(after, g)[s] > group_count(before, g)[s]]


def section(result, limit, collapsed):
    path, image, before, after, verdict, baseline = result
    lines = [f"- `{path}`: **{verdict}**"]
    if after is None:
        return lines
    before = before or EMPTY
    lines += ["", "| Origen | Críticas (antes → PR) | Altas (antes → PR) |", "| --- | --- | --- |"]
    for group, label in GROUPS.items():
        if group == "base" and image:
            label = f"{label} `{image}`"
        old, new = group_count(before, group), group_count(after, group)
        cells = [f"{old[s] if baseline else 'sin dato'} → {new[s]}" for s in SEVERITIES]
        lines.append(f"| {label} | {cells[0]} | {cells[1]} |")
    if not after["classified"]:
        lines += ["", "No se pudo separar la imagen base; todo se cuenta como layers del Dockerfile."]
    if baseline:
        lines += new_vulns([v for key, v in after["vulns"].items() if key not in before["vulns"]], limit, collapsed)
    return lines + [""]


def main():
    base_sha = os.environ.get("BASE_SHA", "")
    dockerfiles = [p for p in git("ls-files").stdout.splitlines() if is_dockerfile(p)]
    changed = set(git("diff", "--name-only", base_sha, "HEAD").stdout.splitlines()) if base_sha else None
    results, failed, base_dir = [], False, None

    for index, path in enumerate(dockerfiles):
        context = os.path.dirname(path) or "."
        if changed is not None and not any(context == "." or f.startswith(context + "/") for f in changed):
            results.append((path, None, None, None, "Pasa: el contexto de build no cambió", True))
            continue

        error = build(path, context, f"pr-scan-head-{index}")
        if error:
            print(f"::warning file={path}::No se pudo construir la imagen del PR: {error}")
            results.append((path, None, None, None, "Omitido: no se pudo construir la imagen del PR", True))
            continue
        with open(path, encoding="utf-8", errors="replace") as handle:
            image = final_base_image(handle.read())

        try:
            after = analyze(scan(f"pr-scan-head-{index}"), base_layer_ids(image, f"pr-scan-head-from-{index}"))
            before, baseline_error = None, None
            old_dockerfile = git("show", f"{base_sha}:{path}") if base_sha else None
            if old_dockerfile is not None and old_dockerfile.returncode == 0:
                if base_dir is None:
                    base_dir = tempfile.mkdtemp(prefix="base-")
                    git("worktree", "add", "--detach", base_dir, base_sha)
                baseline_error = build(os.path.join(base_dir, path), os.path.join(base_dir, context),
                                       f"pr-scan-base-{index}")
                if not baseline_error:
                    before = analyze(scan(f"pr-scan-base-{index}"),
                                     base_layer_ids(final_base_image(old_dockerfile.stdout), f"pr-scan-base-from-{index}"))
        except (RuntimeError, subprocess.TimeoutExpired) as problem:
            print(f"::error file={path}::{problem}")
            results.append((path, None, None, None, "Falla: error al escanear", True))
            failed = True
            continue

        if baseline_error:
            print(f"::warning file={path}::No se pudo construir la rama base: {baseline_error}")
            results.append((path, image, None, after,
                            "Informativo: no se pudo construir la rama base para comparar", False))
            continue
        regressions = worse(before or EMPTY, after)
        if regressions:
            print(f"::error file={path}::El PR empeora la imagen ({'; '.join(regressions)})")
            results.append((path, image, before, after, "Falla: " + "; ".join(regressions), True))
            failed = True
        else:
            results.append((path, image, before, after, "Pasa", True))

    def render(limit, collapsed):
        lines = [line for result in results for line in section(result, limit, collapsed)]
        return lines or ["El repo no tiene Dockerfiles; no hay nada que escanear."]

    verdict = "falla" if failed else "pasa"
    publish([f"## Imagen construida, por layer (Trivy): {verdict}", "", *render(SUMMARY_ROWS, True)])
    emit_comment([f"### Imagen construida, por layer (Trivy): {verdict}", "", *render(COMMENT_ROWS, False)])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
