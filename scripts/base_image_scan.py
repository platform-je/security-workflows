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

SEVERITIES = ("critical", "high")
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


def scan(image, cache={}):
    """Cuenta vulnerabilidades únicas críticas y altas del sistema operativo de la imagen."""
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
        unique = {v["id"]: v["severity"] for v in data["vulnerabilities"]}
        cache[image] = {s: sum(1 for sev in unique.values() if sev == s) for s in SEVERITIES}
    return cache[image]


def publish(lines):
    """Imprime el resumen y lo deja en la página del job."""
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(summary)


def main():
    base_sha = os.environ.get("BASE_SHA", "")
    dockerfiles = [p for p in git("ls-files").stdout.splitlines() if is_dockerfile(p)]
    rows, failed = [], False

    for path in dockerfiles:
        with open(path, encoding="utf-8", errors="replace") as handle:
            head_image = final_base_image(handle.read())
        before = git("show", f"{base_sha}:{path}") if base_sha else None
        base_image = final_base_image(before.stdout) if before and before.returncode == 0 else None

        if head_image is None:
            rows.append((path, base_image, head_image, "Omitido: sin imagen base escaneable"))
            continue
        if head_image == base_image:
            rows.append((path, base_image, head_image, "Pasa: imagen base sin cambios"))
            continue

        if not os.environ.get("SNYK_TOKEN"):
            print(f"::error file={path}::Falta el secret SNYK_TOKEN para escanear {head_image}")
            rows.append((path, base_image, head_image, "Falla: sin token de Snyk"))
            failed = True
            continue
        try:
            head = scan(head_image)
            base = scan(base_image) if base_image else dict.fromkeys(SEVERITIES, 0)
        except RuntimeError as error:
            print(f"::error file={path}::{error}")
            rows.append((path, base_image, head_image, "Falla: error al escanear"))
            failed = True
            continue

        detail = ", ".join(f"{s} {base[s]} → {head[s]}" for s in SEVERITIES)
        if any(head[s] > base[s] for s in SEVERITIES):
            print(f"::error file={path}::{head_image} empeora la imagen base ({detail})")
            rows.append((path, base_image, head_image, f"Falla: {detail}"))
            failed = True
        else:
            rows.append((path, base_image, head_image, f"Pasa: {detail}"))

    lines = ["## Snyk Container: imagen base", ""]
    if rows:
        lines += ["| Dockerfile | Rama base | PR | Resultado |", "| --- | --- | --- | --- |"]
        lines += [f"| `{p}` | {f'`{b}`' if b else 'no existía'} | {f'`{h}`' if h else 'n/a'} | {r} |" for p, b, h, r in rows]
    else:
        lines.append("El repo no tiene Dockerfiles; no hay nada que escanear.")
    publish(lines)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
