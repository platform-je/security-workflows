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
from collections import Counter

from base_image_scan import SEVERITIES, final_base_image, git, is_dockerfile, publish

BUILD_TIMEOUT = 900
SCAN_TIMEOUT = 900
GROUPS = {"base": "Imagen base", "layers": "Layers del Dockerfile"}
LABELS = {"critical": "Críticas", "high": "Altas"}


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
    text = " ".join(text.split()).replace("|", "\\|")
    return text if len(text) <= 90 else text[:87] + "..."


def analyze(report, base_ids):
    """Cuenta CVE únicos por origen (imagen base o layers propios) y por layer propio.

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

    groups = {name: Counter() for name in GROUPS}
    per_layer, seen = {}, set()
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            cve, severity = vuln["VulnerabilityID"], vuln["Severity"].lower()
            layer = (vuln.get("Layer") or {}).get("DiffID")
            group = "base" if layer in base else "layers"
            if (group, cve) not in seen:
                seen.add((group, cve))
                groups[group][severity] += 1
            if group == "layers" and (layer, cve) not in seen:
                seen.add((layer, cve))
                name = instruction(created_by.get(layer, "")) or "layer sin instrucción conocida"
                per_layer.setdefault(name, Counter())[severity] += 1
    return {"groups": groups, "per_layer": per_layer, "classified": is_prefix}


def worse(before, after):
    return [f"{GROUPS[g].lower()}: {LABELS[s].lower()} {before['groups'][g][s]} → {after['groups'][g][s]}"
            for g in GROUPS for s in SEVERITIES if after["groups"][g][s] > before["groups"][g][s]]


def section(path, image, before, after, verdict, baseline=True):
    lines = [f"### `{path}`: {verdict}", ""]
    if after is None:
        return lines
    before = before or {"groups": {name: Counter() for name in GROUPS}}
    lines += ["| Origen | Críticas (antes → PR) | Altas (antes → PR) |", "| --- | --- | --- |"]
    for group, label in GROUPS.items():
        if group == "base" and image:
            label = f"{label} `{image}`"
        cells = [f"{before['groups'][group][s] if baseline else 'sin dato'} → {after['groups'][group][s]}"
                 for s in SEVERITIES]
        lines.append(f"| {label} | {cells[0]} | {cells[1]} |")
    if not after["classified"]:
        lines += ["", "No se pudo separar la imagen base; todo se cuenta como layers del Dockerfile."]
    if after["per_layer"]:
        lines += ["", "Layers del PR que aportan vulnerabilidades:", "",
                  "| Instrucción | Críticas | Altas |", "| --- | --- | --- |"]
        lines += [f"| `{name}` | {count['critical']} | {count['high']} |" for name, count in after["per_layer"].items()]
    return lines + [""]


def main():
    base_sha = os.environ.get("BASE_SHA", "")
    dockerfiles = [p for p in git("ls-files").stdout.splitlines() if is_dockerfile(p)]
    changed = set(git("diff", "--name-only", base_sha, "HEAD").stdout.splitlines()) if base_sha else None
    lines, failed, base_dir = ["## Trivy: imagen construida por layer", ""], False, None

    for index, path in enumerate(dockerfiles):
        context = os.path.dirname(path) or "."
        if changed is not None and not any(context == "." or f.startswith(context + "/") for f in changed):
            lines += section(path, None, None, None, "pasa, el contexto de build no cambió")
            continue

        error = build(path, context, f"pr-scan-head-{index}")
        if error:
            print(f"::warning file={path}::No se pudo construir la imagen del PR: {error}")
            lines += section(path, None, None, None, "omitido, no se pudo construir la imagen del PR")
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
            lines += section(path, None, None, None, "falla, error al escanear")
            failed = True
            continue

        if baseline_error:
            print(f"::warning file={path}::No se pudo construir la rama base: {baseline_error}")
            lines += section(path, image, None, after, "informativo, no se pudo construir la rama base para comparar",
                             baseline=False)
            continue
        regressions = worse(before or {"groups": {name: Counter() for name in GROUPS}}, after)
        if regressions:
            print(f"::error file={path}::El PR empeora la imagen ({'; '.join(regressions)})")
            lines += section(path, image, before, after, "falla")
            failed = True
        else:
            lines += section(path, image, before, after, "pasa")

    if not dockerfiles:
        lines.append("El repo no tiene Dockerfiles; no hay nada que escanear.")
    publish(lines)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
