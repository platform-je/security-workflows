"""Formato compartido de los resultados: resumen del job y comentario del PR."""
import base64
import os

SEVERITIES = ("critical", "high")
SEVERITY_LABELS = {"critical": "Crítica", "high": "Alta"}
COMMENT_ROWS = 15
SUMMARY_ROWS = 300


def cell(text):
    return " ".join(str(text or "").split()).replace("|", "\\|")


def count(vulns):
    return {s: sum(1 for v in vulns if v["severity"] == s) for s in SEVERITIES}


def vuln_table(vulns, limit):
    """Tabla de vulnerabilidades: primero las críticas y, dentro de cada severidad, las que tienen arreglo."""
    ordered = sorted(vulns, key=lambda v: (SEVERITIES.index(v["severity"]), not v.get("fixed"), v["package"], v["id"]))
    with_origin = any(v.get("origin") for v in ordered)
    header = ["Severidad", "Vulnerabilidad", "Paquete", "Versión", "Arreglo"] + (["Origen"] if with_origin else [])
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    for vuln in ordered[:limit]:
        name = f"[{cell(vuln['id'])}]({vuln['url']})" if vuln.get("url") else cell(vuln["id"])
        title = cell(vuln.get("title"))
        if title:
            name += ": " + (title if len(title) <= 70 else title[:67] + "...")
        row = [SEVERITY_LABELS[vuln["severity"]], name, f"`{cell(vuln['package'])}`", cell(vuln.get("version")),
               cell(vuln.get("fixed")) or "sin arreglo"]
        if with_origin:
            row.append(cell(vuln.get("origin")))
        lines.append("| " + " | ".join(row) + " |")
    return lines


def new_vulns(vulns, limit, collapsed):
    """Bloque con las vulnerabilidades que el PR introduce; vacío si no introduce ninguna."""
    if not vulns:
        return []
    totals = count(vulns)
    header = f"El PR introduce {totals['critical']} críticas y {totals['high']} altas"
    if len(vulns) > limit:
        header += f" (se muestran {limit}, primero las críticas)"
    table = vuln_table(vulns, limit)
    if collapsed:
        return ["", "<details>", f"<summary>{header}</summary>", "", *table, "", "</details>", ""]
    return ["", f"**{header}:**", "", *table, ""]


def publish(lines):
    """Imprime el resumen y lo deja en la página del job."""
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(summary)


def emit_comment(lines):
    """Entrega el fragmento del comentario del PR como output del step, en base64."""
    if os.environ.get("GITHUB_OUTPUT"):
        encoded = base64.b64encode(("\n".join(lines) + "\n").encode("utf-8")).decode("ascii")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
            handle.write(f"comment={encoded}\n")
