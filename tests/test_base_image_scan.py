import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from base_image_scan import final_base_image, is_dockerfile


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


if __name__ == "__main__":
    unittest.main()
