import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from base_image_scan import final_base_image, is_dockerfile, parse_snyk, render
from report import new_vulns


class FinalBaseImageTest(unittest.TestCase):
    def test_single_stage(self):
        self.assertEqual(final_base_image("FROM node:14.15.0\nRUN true\n"), "node:14.15.0")

    def test_multi_stage_uses_last_stage(self):
        text = "FROM golang:1.19 AS build\nRUN go build\nFROM alpine:3.12\nCOPY --from=build /app /app\n"
        self.assertEqual(final_base_image(text), "alpine:3.12")

    def test_stage_that_extends_a_previous_stage(self):
        text = "FROM python:3.8-slim AS base\nFROM base AS deps\nFROM deps\n"
        self.assertEqual(final_base_image(text), "python:3.8-slim")

    def test_arg_defaults_and_platform_flag(self):
        text = "ARG TAG=3.20\nFROM --platform=linux/amd64 alpine:${TAG}\n"
        self.assertEqual(final_base_image(text), "alpine:3.20")
        self.assertEqual(final_base_image("FROM alpine:${TAG:-3.19}\n"), "alpine:3.19")

    def test_images_that_cannot_be_scanned(self):
        self.assertIsNone(final_base_image("FROM golang:1.19 AS build\nFROM scratch\n"))
        self.assertIsNone(final_base_image("FROM alpine:${SIN_DEFAULT}\n"))
        self.assertIsNone(final_base_image("FROM --file=/etc/passwd\n"))
        self.assertIsNone(final_base_image("RUN true\n"))

    def test_dockerfile_names(self):
        for name in ("Dockerfile", "api/Dockerfile.prod", "web.dockerfile"):
            self.assertTrue(is_dockerfile(name))
        for name in ("Dockerfiles.md", "docker-compose.yml"):
            self.assertFalse(is_dockerfile(name))


class ReportTest(unittest.TestCase):
    SNYK = {"vulnerabilities": [
        {"id": "SNYK-DEBIAN10-ZLIB-1", "severity": "critical", "title": "Out-of-bounds Write", "packageName": "zlib",
         "version": "1.2.11", "nearestFixedInVersion": "1.2.13", "identifiers": {"CVE": ["CVE-2022-37434"]}},
        {"id": "SNYK-DEBIAN10-ZLIB-1", "severity": "critical", "packageName": "zlib/zlib1g", "version": "1.2.11"},
        {"id": "SNYK-DEBIAN10-GLIBC-2", "severity": "high", "title": "Buffer | Overflow", "packageName": "glibc",
         "version": "2.28", "identifiers": {"CVE": []}},
        {"id": "SNYK-DEBIAN10-TAR-3", "severity": "low", "packageName": "tar", "version": "1.30"},
    ]}

    def test_parse_snyk_keeps_unique_critical_and_high(self):
        vulns = parse_snyk(self.SNYK)
        self.assertEqual([v["id"] for v in vulns], ["CVE-2022-37434", "SNYK-DEBIAN10-GLIBC-2"])
        self.assertEqual(vulns[0]["fixed"], "1.2.13")
        self.assertEqual(vulns[0]["url"], "https://security.snyk.io/vuln/SNYK-DEBIAN10-ZLIB-1")

    def test_new_vulns_table_orders_and_limits(self):
        lines = new_vulns(parse_snyk(self.SNYK), 1, False)
        text = "\n".join(lines)
        self.assertIn("El PR introduce 1 críticas y 1 altas (se muestran 1, primero las críticas)", text)
        self.assertIn("| Crítica | [CVE-2022-37434](https://security.snyk.io/vuln/SNYK-DEBIAN10-ZLIB-1): Out-of-bounds Write | `zlib` | 1.2.11 | 1.2.13 |", text)
        self.assertNotIn("GLIBC", text)
        self.assertEqual(new_vulns([], 15, False), [])

    def test_cells_escape_pipes_and_mark_missing_fix(self):
        text = "\n".join(new_vulns(parse_snyk(self.SNYK), 15, True))
        self.assertIn("Buffer \\| Overflow | `glibc` | 2.28 | sin arreglo |", text)
        self.assertIn("<details>", text)

    def test_render_without_dockerfiles(self):
        self.assertEqual(render([], 15, False), ["El repo no tiene Dockerfiles; no hay nada que escanear."])


if __name__ == "__main__":
    unittest.main()
