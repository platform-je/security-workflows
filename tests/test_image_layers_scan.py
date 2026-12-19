import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from image_layers_scan import analyze, instruction, worse


def vuln(cve, package, severity, layer):
    return {"VulnerabilityID": cve, "PkgName": package, "InstalledVersion": "1.0",
            "Severity": severity, "Layer": {"DiffID": layer}}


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
        self.assertEqual(dict(result["groups"]["base"]), {"critical": 1})
        self.assertEqual(dict(result["groups"]["layers"]), {"high": 1, "critical": 1})
        self.assertEqual(list(result["per_layer"]), ["RUN npm install --production"])

    def test_a_cve_in_several_packages_counts_once_per_origin(self):
        result = analyze(report([
            vuln("CVE-1", "busybox", "HIGH", "sha256:base"),
            vuln("CVE-1", "busybox-binsh", "HIGH", "sha256:base"),
            vuln("CVE-1", "ssl_client", "HIGH", "sha256:base"),
            vuln("CVE-1", "busybox-static", "HIGH", "sha256:app"),
        ]), ["sha256:base"])
        self.assertEqual(dict(result["groups"]["base"]), {"high": 1})
        self.assertEqual(dict(result["groups"]["layers"]), {"high": 1})

        for base_ids in ([], ["sha256:otra"]):
            result = analyze(report([vuln("CVE-1", "zlib", "CRITICAL", "sha256:base")]), base_ids)
            self.assertFalse(result["classified"])
            self.assertEqual(dict(result["groups"]["layers"]), {"critical": 1})

    def test_worse_reports_only_increases(self):
        before = analyze(report([vuln("CVE-1", "zlib", "HIGH", "sha256:base")]), ["sha256:base"])
        same = analyze(report([vuln("CVE-9", "zlib", "HIGH", "sha256:base")]), ["sha256:base"])
        more = analyze(report([vuln("CVE-1", "zlib", "HIGH", "sha256:base"),
                               vuln("CVE-2", "lodash", "HIGH", "sha256:deps")]), ["sha256:base"])
        self.assertEqual(worse(before, same), [])
        self.assertEqual(worse(before, more), ["layers del dockerfile: altas 0 → 1"])

    def test_instruction_is_readable(self):
        self.assertEqual(instruction("RUN /bin/sh -c pip install -r requirements.txt # buildkit"),
                         "RUN pip install -r requirements.txt")
        self.assertEqual(instruction("/bin/sh -c #(nop) ADD file:abc in / "), "ADD file:abc in /")


if __name__ == "__main__":
    unittest.main()
