import tempfile
import unittest
from pathlib import Path

from analysis.semgrep import scan


VULNERABLE_SOURCE = """
import crypto from "crypto";
import fs from "fs";
import { exec } from "child_process";
import multer from "multer";
import cors from "cors";
import nodeSerializer from "node-serialize";

export function loadUser(db, req) {
  const query = `SELECT * FROM users WHERE name = '${req.query.name}'`;
  return db.prepare(query).get();
}

export function showName(element, req) {
  element.innerHTML = req.body.name;
}

export function runTask(req) {
  exec(req.query.command);
}

export function readDocument(req) {
  return fs.readFile(req.params.file, "utf8");
}

export function proxyRequest(req) {
  return fetch(req.query.url);
}

export const credentials = { password: "local-demo-secret-1234" };

export function weakDigest(value) {
  return crypto.createHash("md5").update(value).digest("hex");
}

export function loadSerialized(req) {
  return nodeSerializer.unserialize(req.body.data);
}

export function login(req) {
  return req.body.password === "demo-admin-password";
}

export function lookupRecord(db, req) {
  return db.findById(req.params.id);
}

export const corsOptions = cors({ origin: "*" });

export function sendUser(res, user) {
  return res.json({ password_hash: user.password_hash });
}

export function setSession(response) {
  response.setHeader("Set-Cookie", "sid=value; SameSite=None");
}

export const upload = multer();

export function safeLookup(db, req) {
  return db.prepare("SELECT * FROM users WHERE name = ?").get(req.query.name);
}

export function safeRender(element, req) {
  element.textContent = req.body.name;
}
"""


class SemgrepRuleTests(unittest.TestCase):
    def test_detects_supported_patterns_and_keeps_safe_examples_clear(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            source = target / "app.mjs"
            source.write_text(VULNERABLE_SOURCE)

            findings = scan(target)

        categories = {finding["category"] for finding in findings}
        expected = {
            "SQL Injection",
            "Cross-Site Scripting (XSS)",
            "Command Injection",
            "Path Traversal",
            "Server-Side Request Forgery (SSRF)",
            "Hardcoded Secrets",
            "Weak Cryptography",
            "Insecure Deserialization",
            "Broken Authentication",
            "Broken Access Control / IDOR",
            "Security Misconfiguration",
            "Sensitive Information Exposure",
            "Insecure Session Management",
            "Insecure File Upload",
        }
        self.assertTrue(expected <= categories, expected - categories)
        self.assertTrue(all(finding["finding_status"] == "potential" for finding in findings))
        self.assertTrue(all(finding["confidence"] in {"high", "medium", "low"} for finding in findings))
        self.assertFalse(any(
            finding["category"] in {"SQL Injection", "Cross-Site Scripting (XSS)"}
            and finding["line"] >= VULNERABLE_SOURCE.splitlines().index(
                'export function safeLookup(db, req) {'
            ) + 1
            for finding in findings
        ))

    def test_duplicate_scans_have_stable_finding_fingerprints(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "app.js").write_text(
                "export function render(req, element) { element.innerHTML = req.query.value; }"
            )

            first = scan(target)
            second = scan(target)

        self.assertEqual(
            [finding["fingerprint"] for finding in first],
            [finding["fingerprint"] for finding in second],
        )
        self.assertEqual(
            len({finding["fingerprint"] for finding in first}),
            len(first),
        )


if __name__ == "__main__":
    unittest.main()
