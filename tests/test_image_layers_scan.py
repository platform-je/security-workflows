import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from image_layers_scan import analyze, group_count, instruction, section, worse


def vuln(cve, package, severity, layer, fixed=""):
    return {"VulnerabilityID": cve, "PkgName": package, "InstalledVersion": "1.0", "FixedVersion": fixed,
            "Severity": severity, "Layer": {"DiffID": layer}, "PrimaryURL": f"https://example.test/{cve}"}


def report(vulns):
    return {
        "Metadata": {
            "DiffIDs": ["sha256:base", "sha256:deps", "sha256:app"],
            "ImageConfig": {"history": [
                {"created_by": "/bin/sh -c #(nop) ADD file:abc in / "},
                {"created_by": "/bin/sh -c #(nop)  CMD [\"sh\"]", "empty_layer": True},
                {"created_by": "RUN /bin/sh -c npm install --production # buildkit"},
                {"created_by": "COPY . . # buildkit"},
            ]},
        },
        "Results": [{"Vulnerabilities": vulns}],
    }


class AnalyzeTest(unittest.TestCase):
    def test_splits_base_image_from_dockerfile_layers(self):
        result = analyze(report([
            vuln("CVE-1", "zlib", "CRITICAL", "sha256:base"),
            vuln("CVE-2", "lodash", "HIGH", "sha256:deps"),
            vuln("CVE-2", "lodash", "HIGH", "sha256:deps"),  # duplicado
            vuln("CVE-3", "express", "CRITICAL", "sha256:deps"),
        ]), ["sha256:base"])
        self.assertTrue(result["classified"])
        self.assertEqual(group_count(result, "base"), {"critical": 1, "high": 0})
        self.assertEqual(group_count(result, "layers"), {"critical": 1, "high": 1})
        self.assertEqual(result["vulns"][("layers", "CVE-2")]["origin"], "`RUN npm install --production`")
        self.assertEqual(result["vulns"][("base", "CVE-1")]["origin"], "Imagen base")

    def test_a_cve_in_several_packages_counts_once_per_origin(self):
        result = analyze(report([
            vuln("CVE-1", "busybox", "HIGH", "sha256:base"),
            vuln("CVE-1", "busybox-binsh", "HIGH", "sha256:base"),
            vuln("CVE-1", "ssl_client", "HIGH", "sha256:base"),
            vuln("CVE-1", "busybox-static", "HIGH", "sha256:app"),
        ]), ["sha256:base"])
        self.assertEqual(group_count(result, "base"), {"critical": 0, "high": 1})
        self.assertEqual(group_count(result, "layers"), {"critical": 0, "high": 1})
        self.assertEqual(result["vulns"][("base", "CVE-1")]["package"], "busybox, busybox-binsh +1")

    def test_unknown_base_counts_everything_as_dockerfile_layers(self):
        for base_ids in ([], ["sha256:otra"]):
            result = analyze(report([vuln("CVE-1", "zlib", "CRITICAL", "sha256:base")]), base_ids)
            self.assertFalse(result["classified"])
            self.assertEqual(group_count(result, "layers"), {"critical": 1, "high": 0})

    def test_worse_reports_only_increases(self):
        before = analyze(report([vuln("CVE-1", "zlib", "HIGH", "sha256:base")]), ["sha256:base"])
        same = analyze(report([vuln("CVE-9", "zlib", "HIGH", "sha256:base")]), ["sha256:base"])
        more = analyze(report([vuln("CVE-1", "zlib", "HIGH", "sha256:base"),
                               vuln("CVE-2", "lodash", "HIGH", "sha256:deps")]), ["sha256:base"])
        self.assertEqual(worse(before, same), [])
        self.assertEqual(worse(before, more), ["layers del dockerfile: altas 0 → 1"])

    def test_section_lists_only_what_the_pr_introduces(self):
        before = analyze(report([vuln("CVE-1", "zlib", "HIGH", "sha256:base")]), ["sha256:base"])
        after = analyze(report([vuln("CVE-1", "zlib", "HIGH", "sha256:base"),
                                vuln("CVE-2", "lodash", "CRITICAL", "sha256:deps", fixed="4.17.21")]), ["sha256:base"])
        text = "\n".join(section(("Dockerfile", "node:14", before, after, "Falla", True), 15, False))
        self.assertIn("El PR introduce 1 críticas y 0 altas", text)
        self.assertIn("| Crítica | [CVE-2](https://example.test/CVE-2) | `lodash` | 1.0 | 4.17.21 | `RUN npm install --production` |", text)
        self.assertNotIn("[CVE-1]", text)

    def test_section_without_baseline_shows_no_new_list(self):
        after = analyze(report([vuln("CVE-2", "lodash", "HIGH", "sha256:deps")]), ["sha256:base"])
        text = "\n".join(section(("Dockerfile", "node:14", None, after, "Informativo", False), 15, False))
        self.assertIn("sin dato → 1", text)
        self.assertNotIn("El PR introduce", text)

    def test_instruction_is_readable(self):
        self.assertEqual(instruction("RUN /bin/sh -c pip install -r requirements.txt # buildkit"),
                         "RUN pip install -r requirements.txt")
        self.assertEqual(instruction("/bin/sh -c #(nop) ADD file:abc in / "), "ADD file:abc in /")


if __name__ == "__main__":
    unittest.main()
