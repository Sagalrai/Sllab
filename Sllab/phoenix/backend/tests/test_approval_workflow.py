import difflib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND = Path(__file__).resolve().parents[1]
PROJECT = BACKEND.parent
sys.path.insert(0, str(BACKEND))

import database.models as models

TEST_DATABASE_ROOT = tempfile.TemporaryDirectory(prefix="phoenix-approval-db-")
models.DB = str(Path(TEST_DATABASE_ROOT.name) / "phoenix-test.db")
os.environ["PHOENIX_ADMIN_KEY"] = "test-admin-key-long-enough"
os.environ["PHOENIX_ADMIN_ID"] = "test-developer"

import main
import analysis.findings as pipeline
from repair.ai_engine import GeminiRequestError
from repair.patch_generator import PatchValidationError, sha
from verification.test_runner import StageResult, VerificationReport


TEST_WEBSITE = PROJECT.parent / "Phoenix-Test-Website"
ORIGINAL_SOURCE = """// !!! DELIBERATELY VULNERABLE: SQL injection. Local demo only. !!!
export function login(db, username, passwordHash) {
  const sql = `SELECT id, username FROM users WHERE username = '${username}' AND password_hash = '${passwordHash}'`;
  return db.prepare(sql).get() || null;
}
"""
PATCHED_SOURCE = ORIGINAL_SOURCE.replace(
    "const sql = `SELECT id, username FROM users WHERE username = '${username}' AND password_hash = '${passwordHash}'`;\n"
    "  return db.prepare(sql).get() || null;",
    "const sql = `SELECT id, username FROM users WHERE username = ? AND password_hash = ?`;\n"
    "  return db.prepare(sql).get(username, passwordHash) || null;",
)
if PATCHED_SOURCE == ORIGINAL_SOURCE:
    raise RuntimeError("Approval tests could not prepare the known safe demo replacement")

ASSESSMENT = {
    "assessment": "CONFIRMED",
    "confidence": "high",
    "where": "lib/auth.mjs:3",
    "root_cause": "Request values are interpolated into SQL.",
    "evidence": "The username and password enter the SQL string.",
    "impact": "A crafted login request could change the query.",
    "security_property": "Request values must remain data.",
    "smallest_fix": "Use placeholders and bind both values.",
    "behavior_to_preserve": "Return the matching user or null.",
    "explanation": "The query uses request values as SQL syntax.",
}


class ApprovalWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="phoenix-approval-")
        self.root = Path(self.temporary.name)
        self.target = self.root / "Phoenix-Test-Website"
        shutil.copytree(
            TEST_WEBSITE,
            self.target,
            ignore=shutil.ignore_patterns(
                ".env", ".env.*", ".git", ".next", "node_modules", "*.db", "*.sqlite*"
            ),
        )
        (self.target / "lib/auth.mjs").write_text(ORIGINAL_SOURCE)
        self.backups = self.root / "backups"
        self.database = self.root / "state.db"
        models.DB = str(self.database)
        models.init()
        self.backup_roots = patch.object(main, "BACKUP_ROOT", self.backups)
        import project_registry
        self.target_roots = patch.object(project_registry, "TARGET_ROOT", self.root)
        self.backup_roots.start()
        self.target_roots.start()
        models.query(
            """INSERT OR REPLACE INTO projects(id,name,target_path,created_at,gemini_enabled)
               VALUES(?,?,?,?,1)""",
            ("demo", "Phoenix Test Website", str(self.target), 1.0),
        )
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.backup_roots.stop)
        self.addCleanup(self.target_roots.stop)
        self.client = TestClient(main.app)
        self.headers = {"x-admin-key": "test-admin-key-long-enough"}
        self.original_path = self.target / "lib/auth.mjs"
        self.original_bytes = self.original_path.read_bytes()

    def seed_finding(self, file="lib/auth.mjs"):
        relative = Path(file)
        source = (self.target / relative).read_text() if file == "lib/auth.mjs" else ORIGINAL_SOURCE
        proposed = PATCHED_SOURCE if file == "lib/auth.mjs" else PATCHED_SOURCE
        diff = "".join(difflib.unified_diff(
            source.splitlines(True), proposed.splitlines(True), "a/lib/auth.mjs", "b/lib/auth.mjs"
        ))
        finding_id = models.query(
            """INSERT INTO findings(
                   project,ts,file,line,message,status,diff,patched,base_sha,logs,original,
                   application_status,category,rule_id,finding_status
               ) VALUES(?,?,?,?,?,'awaiting_approval',?,?,?,?,?,'awaiting_approval',
                        'SQL Injection','phoenix.sql-injection','repair_proposed')""",
            (
                "demo", 1.0, file, 3, "SQL injection in login",
                diff, proposed, sha(source),
                "Proposed patch passed isolated tests and Semgrep rescan.",
                source,
            ),
        )
        return finding_id

    @staticmethod
    def finding_fixture(**overrides):
        finding = {
            "file": "lib/auth.mjs",
            "line": 3,
            "line_end": 3,
            "message": "Untrusted input reaches a database query.",
            "severity": "high",
            "category": "SQL Injection",
            "confidence": "high",
            "finding_status": "potential",
            "rule_id": "phoenix.sql-injection",
            "fingerprint": sha("SQL injection fixture"),
            "evidence": "db.prepare(sql)",
            "root_cause": "Request data is interpolated.",
            "impact": "The database query can be changed.",
            "recommended_fix": "Use a parameterized query.",
            "security_property": "Request values remain data.",
        }
        return {**finding, **overrides}

    def proposal_fixture(self, **overrides):
        proposal = {
            "diff": "safe diff",
            "patched": PATCHED_SOURCE,
            "original": ORIGINAL_SOURCE,
            "base_sha": sha(ORIGINAL_SOURCE),
            "assessment": ASSESSMENT,
            "explanation": "Both values are bound separately.",
            "remaining_risks": "Other login routes still need review.",
        }
        return {**proposal, **overrides}

    def get_finding(self, finding_id):
        return models.query(
            "SELECT * FROM findings WHERE id=? AND project='demo'", (finding_id,)
        )[0]

    def test_approval_applies_exact_proposal_and_verifies_in_isolation(self):
        finding_id = self.seed_finding()

        response = self.client.post(
            f"/projects/demo/findings/{finding_id}/approve", headers=self.headers
        )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "verified")
        self.assertEqual(self.original_path.read_text(), PATCHED_SOURCE)
        finding = self.get_finding(finding_id)
        self.assertEqual(finding["status"], "verified")
        self.assertEqual(finding["application_status"], "verified")
        self.assertEqual(finding["finding_status"], "verified_fixed")
        self.assertEqual(finding["decision_by"], "test-developer")
        self.assertIsNotNone(finding["decision_at"])
        self.assertIsNotNone(finding["applied_at"])
        backup = self.backups / str(finding_id) / "lib/auth.mjs"
        self.assertEqual(backup.read_bytes(), self.original_bytes)
        self.assertEqual(backup.parent.parent.stat().st_mode & 0o777, 0o700)
        self.assertIn("# tests 2", finding["logs"])
        self.assertEqual(finding["finding_status"], "verified_fixed")
        self.assertIn("Semgrep rescan: PASS", finding["logs"])
        self.assertIn("Updated project rescan: PASS", finding["logs"])
        self.assertFalse(any(f["file"] == "lib/auth.mjs" for f in main.scan(self.target)))
        audit = models.query(
            "SELECT message FROM timeline WHERE project='demo' ORDER BY id", ()
        )
        self.assertTrue(any("You approved this fix" in item["message"] for item in audit))
        dashboard_state = self.client.get("/projects/demo/state", headers=self.headers).json()
        displayed = next(item for item in dashboard_state["findings"] if item["id"] == finding_id)
        self.assertEqual(displayed["status"], "verified")
        self.assertTrue(displayed["diff"])
        self.assertIn("Updated project rescan: PASS", displayed["logs"])
        self.assertTrue(any(
            "fix is applied and all checks passed" in item["message"].lower()
            for item in dashboard_state["timeline"]
        ))

        duplicate = self.client.post(
            f"/projects/demo/findings/{finding_id}/approve", headers=self.headers
        )
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(self.original_path.read_text(), PATCHED_SOURCE)

    def test_rejection_records_actor_and_preserves_original(self):
        finding_id = self.seed_finding()

        response = self.client.post(
            f"/projects/demo/findings/{finding_id}/reject", headers=self.headers
        )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "rejected")
        self.assertEqual(self.original_path.read_bytes(), self.original_bytes)
        finding = self.get_finding(finding_id)
        self.assertEqual(finding["decision_by"], "test-developer")
        self.assertIsNotNone(finding["decision_at"])
        self.assertEqual(finding["application_status"], "rejected")
        audit = models.query("SELECT message FROM timeline WHERE project='demo'", ())
        self.assertTrue(any("rejected by test-developer" in item["message"] for item in audit))

        duplicate = self.client.post(
            f"/projects/demo/findings/{finding_id}/reject", headers=self.headers
        )
        self.assertEqual(duplicate.status_code, 409)

    def test_stale_patch_is_rejected_without_overwriting_target(self):
        finding_id = self.seed_finding()
        changed = self.original_bytes + b"\n// changed after review\n"
        self.original_path.write_bytes(changed)

        response = self.client.post(
            f"/projects/demo/findings/{finding_id}/approve", headers=self.headers
        )

        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.original_path.read_bytes(), changed)
        self.assertEqual(self.get_finding(finding_id)["status"], "failed")
        self.assertFalse(self.backups.exists())

    def test_post_application_failure_restores_backup(self):
        finding_id = self.seed_finding()
        with patch.object(
            main,
            "verify_stages",
            return_value=VerificationReport(
                StageResult("failed", "simulated test failure"),
                StageResult("passed", "rescan passed"),
            ),
        ):
            response = self.client.post(
                f"/projects/demo/findings/{finding_id}/approve", headers=self.headers
            )

        self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(response.json()["detail"]["status"], "rolled_back")
        self.assertEqual(self.original_path.read_bytes(), self.original_bytes)
        finding = self.get_finding(finding_id)
        self.assertEqual(finding["status"], "rolled_back")
        self.assertEqual(finding["application_status"], "rolled_back")
        self.assertIn("simulated test failure", finding["logs"])
        attempts = models.query(
            "SELECT stage,result FROM workflow_attempts WHERE finding_id=?",
            (finding_id,),
        )
        self.assertIn(
            {"stage": "docker_verification", "result": "failed"},
            attempts,
        )
        self.assertFalse(any(item["stage"] == "repair_generation" and item["result"] == "failed"
                             for item in attempts))
        self.assertEqual(
            (self.backups / str(finding_id) / "lib/auth.mjs").read_bytes(),
            self.original_bytes,
        )

    def test_path_traversal_is_rejected_and_original_is_untouched(self):
        outside = self.root / "outside.mjs"
        outside.write_text("must remain untouched")
        finding_id = self.seed_finding("../outside.mjs")

        response = self.client.post(
            f"/projects/demo/findings/{finding_id}/approve", headers=self.headers
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.original_path.read_bytes(), self.original_bytes)
        self.assertEqual(outside.read_text(), "must remain untouched")
        self.assertEqual(self.get_finding(finding_id)["status"], "failed")

    def test_approval_requires_admin_authentication(self):
        finding_id = self.seed_finding()

        response = self.client.post(f"/projects/demo/findings/{finding_id}/approve")

        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.original_path.read_bytes(), self.original_bytes)
        self.assertEqual(self.get_finding(finding_id)["status"], "awaiting_approval")

    def test_project_creation_is_persisted_and_limited_to_local_target_root(self):
        target = self.root / "another-app"
        shutil.copytree(TEST_WEBSITE, target, ignore=shutil.ignore_patterns(
            ".env", ".env.*", ".git", ".next", "node_modules", "*.db", "*.sqlite*"
        ))

        response = self.client.post(
            "/projects",
            headers=self.headers,
            json={"name": "Another app", "target_path": str(target)},
        )

        self.assertEqual(response.status_code, 201, response.text)
        project = response.json()
        stored = models.query("SELECT * FROM projects WHERE id=?", (project["id"],))
        self.assertEqual(stored[0]["name"], "Another app")
        self.assertEqual(Path(stored[0]["target_path"]), target)
        self.assertEqual(stored[0]["gemini_enabled"], 0)
        self.assertFalse(project["gemini_enabled"])
        self.assertEqual(project["target_name"], "another-app")

        enabled = self.client.post(
            f"/projects/{project['id']}/gemini",
            headers=self.headers,
            json={"allow_gemini": True},
        )
        self.assertEqual(enabled.status_code, 200, enabled.text)
        self.assertTrue(models.query(
            "SELECT gemini_enabled FROM projects WHERE id=?", (project["id"],)
        )[0]["gemini_enabled"])

        outside = self.root.parent / f"outside-{self.root.name}"
        outside.mkdir()
        rejected = self.client.post(
            "/projects",
            headers=self.headers,
            json={"name": "Outside", "target_path": str(outside)},
        )
        self.assertEqual(rejected.status_code, 400)

        import project_registry
        with patch.object(project_registry, "TARGET_ROOT", PROJECT.parent.parent):
            product_parent = self.client.post(
                "/projects",
                headers=self.headers,
                json={"name": "Phoenix source", "target_path": str(PROJECT.parent)},
            )
        self.assertEqual(product_parent.status_code, 400)

    def test_manual_scan_queues_the_registered_local_target(self):
        with patch.object(main, "investigate") as investigate:
            response = self.client.post("/projects/demo/scan", headers=self.headers)

        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(response.json()["status"], "queued")
        investigate.assert_called_once_with("demo", self.target)

    def test_detection_proposal_and_isolated_verification_wait_for_approval(self):
        diff = "".join(difflib.unified_diff(
            ORIGINAL_SOURCE.splitlines(True),
            PATCHED_SOURCE.splitlines(True),
            "a/lib/auth.mjs",
            "b/lib/auth.mjs",
        ))
        proposal = {
            "diff": diff,
            "patched": PATCHED_SOURCE,
            "original": ORIGINAL_SOURCE,
            "base_sha": sha(ORIGINAL_SOURCE),
            "assessment": ASSESSMENT,
            "explanation": "Values are bound separately.",
            "remaining_risks": "Other query paths still need review.",
        }

        with patch.object(pipeline, "assess", return_value=ASSESSMENT), patch.object(
            pipeline, "generate", return_value=proposal
        ):
            pipeline.investigate("demo", self.target)

        findings = models.query("SELECT * FROM findings WHERE project='demo'", ())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["status"], "awaiting_approval")
        self.assertEqual(findings[0]["application_status"], "awaiting_approval")
        self.assertIn("Tests passed in Docker", findings[0]["logs"])
        self.assertIn("Semgrep rescan: PASS", findings[0]["logs"])
        self.assertEqual(findings[0]["finding_status"], "repair_proposed")
        self.assertEqual(models.query(
            "SELECT COUNT(*) AS count FROM repair_proposals WHERE finding_id=?",
            (findings[0]["id"],),
        )[0]["count"], 1)
        self.assertEqual(self.original_path.read_bytes(), self.original_bytes)

    def test_gemini_failure_keeps_the_issue_and_is_not_a_test_failure(self):
        finding = self.finding_fixture()
        with patch.object(pipeline, "scan", return_value=[finding]), patch.object(
            pipeline,
            "assess",
            side_effect=GeminiRequestError(
                "Phoenix could not connect to Gemini. Check the internet connection and try again.",
                kind="network",
                retryable=True,
                attempts=3,
            ),
        ), patch.object(pipeline, "verify_stages") as verify:
            pipeline.investigate("demo", self.target)

        stored = models.query("SELECT * FROM findings WHERE project='demo'", ())[0]
        self.assertEqual(stored["status"], "detected")
        self.assertEqual(stored["application_status"], "not_requested")
        self.assertEqual(stored["repair_status"], "failed")
        self.assertEqual(stored["error_stage"], "repair_generation")
        self.assertEqual(stored["docker_status"], "not_started")
        self.assertEqual(stored["finding_status"], "potential")
        self.assertTrue(stored["retryable"])
        verify.assert_not_called()
        attempts = models.query(
            "SELECT stage,result FROM workflow_attempts WHERE finding_id=?",
            (stored["id"],),
        )
        self.assertTrue(any(
            item["stage"] == "repair_generation" and item["result"] == "failed"
            for item in attempts
        ))
        self.assertFalse(any(item["stage"] == "docker_verification" for item in attempts))

    def test_retry_uses_the_same_finding_and_keeps_both_attempts(self):
        finding = self.finding_fixture()
        proposal = self.proposal_fixture()
        with patch.object(pipeline, "scan", return_value=[finding]), patch.object(
            pipeline,
            "assess",
            side_effect=GeminiRequestError(
                "Gemini is temporarily unavailable.",
                kind="service_unavailable",
                retryable=True,
                attempts=3,
            ),
        ):
            pipeline.investigate("demo", self.target)

        original = models.query("SELECT id FROM findings WHERE project='demo'", ())[0]["id"]
        with patch.object(main, "retry_repair") as retry:
            response = self.client.post(
                f"/projects/demo/findings/{original}/repair",
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 202, response.text)
        retry.assert_called_once_with("demo", self.target, original)

        with patch.object(pipeline, "assess", return_value=ASSESSMENT), patch.object(
            pipeline, "generate", return_value=proposal
        ), patch.object(
            pipeline,
            "verify_stages",
            return_value=VerificationReport(
                StageResult("passed", "tests passed"),
                StageResult("passed", "no issues remain"),
            ),
        ):
            pipeline.retry_repair("demo", self.target, original)

        stored = self.get_finding(original)
        self.assertEqual(stored["status"], "awaiting_approval")
        self.assertTrue(stored["patched"])
        self.assertEqual(
            models.query("SELECT COUNT(*) AS count FROM findings WHERE project='demo'", ())[0]["count"],
            1,
        )
        attempts = models.query(
            "SELECT stage,result FROM workflow_attempts WHERE finding_id=? ORDER BY id",
            (original,),
        )
        self.assertTrue(any(
            row["stage"] == "repair_generation" and row["result"] == "failed"
            for row in attempts
        ))
        self.assertTrue(any(
            row["stage"] == "repair_generation" and row["result"] == "passed"
            for row in attempts
        ))
        self.assertTrue(any(row["stage"] == "docker_verification" for row in attempts))

    def test_manual_retry_waits_for_gemini_rate_limit_instruction(self):
        finding = self.finding_fixture()
        with patch.object(pipeline, "scan", return_value=[finding]), patch.object(
            pipeline,
            "assess",
            side_effect=GeminiRequestError(
                "Gemini is rate limited. Wait at least 120 seconds before trying again.",
                kind="rate_limit",
                retryable=True,
                attempts=3,
                retry_after=120,
            ),
        ):
            pipeline.investigate("demo", self.target)

        finding_id = models.query(
            "SELECT id FROM findings WHERE project='demo'", ()
        )[0]["id"]
        response = self.client.post(
            f"/projects/demo/findings/{finding_id}/repair",
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 429, response.text)
        self.assertIn("wait", response.json()["detail"].lower())
        self.assertEqual(response.headers["retry-after"], "120")
        self.assertFalse(any(
            attempt["result"] == "queued"
            for attempt in models.query(
                "SELECT result FROM workflow_attempts WHERE finding_id=?",
                (finding_id,),
            )
        ))

    def test_patch_validation_failure_is_separate_from_safe_tests(self):
        finding = self.finding_fixture()
        with patch.object(pipeline, "scan", return_value=[finding]), patch.object(
            pipeline,
            "generate",
            side_effect=PatchValidationError(
                "Patch changed the function signature.",
                repair_generated=True,
            ),
        ), patch.object(pipeline, "assess", return_value=ASSESSMENT), patch.object(
            pipeline, "verify_stages"
        ) as verify:
            pipeline.investigate("demo", self.target)

        stored = models.query("SELECT * FROM findings WHERE project='demo'", ())[0]
        self.assertEqual(stored["status"], "detected")
        self.assertEqual(stored["repair_status"], "failed")
        self.assertEqual(stored["validation_status"], "failed")
        self.assertEqual(stored["error_stage"], "patch_validation")
        verify.assert_not_called()
        attempts = models.query(
            "SELECT stage,result FROM workflow_attempts WHERE finding_id=?",
            (stored["id"],),
        )
        self.assertTrue(any(row["stage"] == "patch_validation" and row["result"] == "failed"
                            for row in attempts))
        self.assertFalse(any(row["stage"] == "docker_verification" for row in attempts))

    def test_docker_and_semgrep_failures_keep_separate_statuses(self):
        finding = self.finding_fixture()
        proposal = self.proposal_fixture()
        report = VerificationReport(
            StageResult("failed", "The tests found a regression."),
            StageResult("passed", "No matching security issues remain."),
        )
        with patch.object(pipeline, "scan", return_value=[finding]), patch.object(
            pipeline, "assess", return_value=ASSESSMENT
        ), patch.object(
            pipeline, "generate", return_value=proposal
        ), patch.object(pipeline, "verify_stages", return_value=report) as verify:
            pipeline.investigate("demo", self.target)

        stored = models.query("SELECT * FROM findings WHERE project='demo'", ())[0]
        self.assertEqual(stored["status"], "detected")
        self.assertEqual(stored["application_status"], "not_requested")
        self.assertEqual(stored["docker_status"], "failed")
        self.assertEqual(stored["semgrep_status"], "passed")
        self.assertEqual(stored["error_stage"], "docker_verification")
        self.assertEqual(stored["finding_status"], "verification_failed")
        self.assertEqual(verify.call_count, 2)
        attempts = models.query(
            "SELECT stage,result FROM workflow_attempts WHERE finding_id=?",
            (stored["id"],),
        )
        self.assertIn(
            {"stage": "docker_verification", "result": "failed"},
            attempts,
        )
        self.assertIn(
            {"stage": "semgrep_rescan", "result": "passed"},
            attempts,
        )

    def test_detection_failure_has_its_own_history_stage(self):
        with patch.object(pipeline, "scan", side_effect=RuntimeError("scanner unavailable")):
            pipeline.investigate("demo", self.target)

        attempts = models.query(
            "SELECT stage,result,summary,details FROM workflow_attempts WHERE project='demo'",
            (),
        )
        self.assertEqual(len(attempts), 1)
        self.assertEqual(attempts[0]["stage"], "detection")
        self.assertEqual(attempts[0]["result"], "failed")
        self.assertIn("scanner unavailable", attempts[0]["details"])
        state = self.client.get("/projects/demo/state", headers=self.headers).json()
        self.assertEqual(state["attempts"][0]["stage"], "detection")

    def test_legacy_gemini_errors_migrate_without_becoming_application_failures(self):
        finding_id = models.query(
            """INSERT INTO findings(project,ts,file,line,message,status,logs,application_status)
               VALUES('demo',1,'lib/auth.mjs',3,'SQL interpolation','failed',
                      'Gemini API request failed (network or timeout)','failed')"""
        )
        models.query(
            """INSERT INTO timeline(project,ts,message)
               VALUES('demo',2,'Pipeline error: Gemini API request failed (network or timeout)')"""
        )

        models.init()

        stored = self.get_finding(finding_id)
        self.assertEqual(stored["status"], "detected")
        self.assertEqual(stored["application_status"], "not_requested")
        self.assertEqual(stored["error_stage"], "repair_generation")
        migrated = models.query(
            "SELECT stage,result,details,retryable FROM workflow_attempts WHERE finding_id=?",
            (finding_id,),
        )
        self.assertEqual(migrated[0]["stage"], "repair_generation")
        self.assertTrue(migrated[0]["retryable"])
        self.assertIn("network or timeout", migrated[0]["details"])

    def test_scanning_without_gemini_consent_keeps_the_finding_local(self):
        models.query("UPDATE projects SET gemini_enabled=0 WHERE id='demo'")
        finding = self.finding_fixture()
        with patch.object(pipeline, "scan", return_value=[finding]), patch.object(
            pipeline, "assess"
        ) as assess, patch.object(pipeline, "generate") as generate:
            pipeline.investigate("demo", self.target)

        stored = models.query("SELECT * FROM findings WHERE project='demo'", ())[0]
        self.assertEqual(stored["status"], "detected")
        self.assertEqual(stored["application_status"], "not_requested")
        assess.assert_not_called()
        generate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
