import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.analyzers.compiler import validate_solidity_compilation  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.main import app  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class VulnoraEndToEndTests(unittest.TestCase):
    mongod_proc = None
    db_dir = None
    orig_uri = None
    orig_db_name = None

    @classmethod
    def setUpClass(cls):
        mongod_bin = shutil.which("mongod")
        if not mongod_bin:
            raise RuntimeError("mongod binary is required to run end-to-end MongoDB tests.")

        port = _free_port()
        cls.db_dir = tempfile.mkdtemp(prefix="vulnora_e2e_mongo_")
        log_path = os.path.join(cls.db_dir, "mongod.log")
        cls.mongod_proc = subprocess.Popen(
            [
                mongod_bin,
                "--dbpath",
                cls.db_dir,
                "--port",
                str(port),
                "--bind_ip",
                "127.0.0.1",
                "--logpath",
                log_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Wait for mongod port to accept connections
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("Timed out waiting for temporary mongod to start.")

        cls.orig_uri = settings.MONGODB_URI
        cls.orig_db_name = settings.DATABASE_NAME
        settings.MONGODB_URI = f"mongodb://127.0.0.1:{port}"
        settings.DATABASE_NAME = "vulnora_e2e_test_db"

    @classmethod
    def tearDownClass(cls):
        if cls.orig_uri is not None:
            settings.MONGODB_URI = cls.orig_uri
        if cls.orig_db_name is not None:
            settings.DATABASE_NAME = cls.orig_db_name
        if cls.mongod_proc:
            cls.mongod_proc.terminate()
            try:
                cls.mongod_proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                cls.mongod_proc.kill()
        if cls.db_dir:
            shutil.rmtree(cls.db_dir, ignore_errors=True)

    def test_full_capstone_workflows(self):
        vault_code = (REPO_ROOT / "contracts" / "vulnerable" / "VulnerableVault.sol").read_text(encoding="utf-8")

        with TestClient(app) as client:
            # 1. Auth: Register Alice & Bob
            r_alice = client.post(
                "/api/auth/register",
                json={"name": "Alice Auditor", "email": "alice@example.com", "password": "password123"},
            )
            self.assertEqual(r_alice.status_code, 201, r_alice.text)
            alice_headers = {"Authorization": f"Bearer {r_alice.json()['access_token']}"}

            r_bob = client.post(
                "/api/auth/register",
                json={"name": "Bob Reviewer", "email": "bob@example.com", "password": "password123"},
            )
            self.assertEqual(r_bob.status_code, 201, r_bob.text)
            bob_headers = {"Authorization": f"Bearer {r_bob.json()['access_token']}"}

            # Unauthenticated access must fail
            self.assertIn(client.get("/api/dashboard/analytics").status_code, (401, 403))

            # Empty state analytics for Alice
            empty_analytics = client.get("/api/dashboard/analytics", headers=alice_headers)
            self.assertEqual(empty_analytics.status_code, 200)
            self.assertEqual(empty_analytics.json()["summary"]["total_scans"], 0)
            self.assertEqual(empty_analytics.json()["summary"]["total_vulnerabilities"], 0)

            # 2. Scan VulnerableVault.sol as Alice
            scan_res = client.post(
                "/api/scans/paste",
                headers=alice_headers,
                json={"filename": "VulnerableVault.sol", "source_code": vault_code},
            )
            self.assertEqual(scan_res.status_code, 200, scan_res.text)
            scan = scan_res.json()
            scan_id = scan["id"]
            self.assertGreater(scan["risk_score"], 0)
            self.assertGreaterEqual(len(scan["findings"]), 3)

            detectors = {f["detector"]: f for f in scan["findings"]}
            self.assertIn("reentrancy-eth", detectors)
            self.assertIn("tx-origin", detectors)

            # Bob cannot access Alice's scan, AutoFix, or Threat Model
            self.assertEqual(client.get(f"/api/scans/{scan_id}", headers=bob_headers).status_code, 404)
            self.assertEqual(
                client.post(
                    "/api/autofix/generate",
                    headers=bob_headers,
                    json={"scan_id": scan_id, "finding_id": detectors["reentrancy-eth"]["id"]},
                ).status_code,
                404,
            )
            self.assertEqual(
                client.post(f"/api/threat-model/generate/{scan_id}", headers=bob_headers).status_code,
                404,
            )

            # 3. Feature 1: AI AutoFix — Generate, Inspect, Reject, Accept & New Version
            reent_finding = detectors["reentrancy-eth"]
            patch_res = client.post(
                "/api/autofix/generate",
                headers=alice_headers,
                json={"scan_id": scan_id, "finding_id": reent_finding["id"]},
            )
            self.assertEqual(patch_res.status_code, 200, patch_res.text)
            patch = patch_res.json()
            self.assertEqual(patch["decision_status"], "pending")
            self.assertIn("nonReentrant", patch["patched_code"])
            self.assertGreater(len(patch["changed_lines"]), 0)
            self.assertEqual(patch["post_patch_analysis"]["original_finding_status"], "resolved")
            self.assertLess(patch["post_patch_analysis"]["risk_score"], scan["risk_score"])
            self.assertIn(patch["compiler_validation"]["status"], ("compiled", "compiler_unavailable"))

            # Verify original scan remains untouched before & after decision
            orig_check = client.get(f"/api/scans/{scan_id}", headers=alice_headers).json()
            self.assertEqual(orig_check["source_code"], vault_code)

            # Generate second patch (tx-origin) and reject it
            tx_patch_res = client.post(
                "/api/autofix/generate",
                headers=alice_headers,
                json={"scan_id": scan_id, "finding_id": detectors["tx-origin"]["id"]},
            )
            self.assertEqual(tx_patch_res.status_code, 200, tx_patch_res.text)
            tx_patch_id = tx_patch_res.json()["id"]

            reject_res = client.post(
                f"/api/autofix/{tx_patch_id}/decision",
                headers=alice_headers,
                json={"decision": "rejected"},
            )
            self.assertEqual(reject_res.status_code, 200)
            self.assertEqual(reject_res.json()["decision_status"], "rejected")
            self.assertIsNone(reject_res.json()["new_scan_id"])

            # Accept the reentrancy patch -> creates new scan & new contract version v2
            accept_res = client.post(
                f"/api/autofix/{patch['id']}/decision",
                headers=alice_headers,
                json={"decision": "accepted"},
            )
            self.assertEqual(accept_res.status_code, 200, accept_res.text)
            accepted_patch = accept_res.json()
            self.assertEqual(accepted_patch["decision_status"], "accepted")
            self.assertIsNotNone(accepted_patch["new_scan_id"])
            self.assertIsNotNone(accepted_patch["new_version_id"])

            new_scan = client.get(f"/api/scans/{accepted_patch['new_scan_id']}", headers=alice_headers).json()
            self.assertEqual(new_scan["version_number"], 2)
            self.assertLess(new_scan["risk_score"], scan["risk_score"])

            # Original scan is still completely preserved
            orig_after = client.get(f"/api/scans/{scan_id}", headers=alice_headers).json()
            self.assertEqual(orig_after["source_code"], vault_code)
            self.assertEqual(orig_after["risk_score"], scan["risk_score"])

            # Remediation history & versions endpoints
            hist = client.get("/api/autofix/history", headers=alice_headers).json()
            self.assertEqual(len(hist), 2)
            versions = client.get("/api/autofix/versions", headers=alice_headers).json()
            self.assertEqual(len(versions), 2)
            self.assertEqual({v["version_number"] for v in versions}, {1, 2})

            # Broken Solidity must honestly report compile_failed
            broken_compile = validate_solidity_compilation("contract Broken { function x() {")
            self.assertFalse(broken_compile["compiled"])
            self.assertEqual(broken_compile["status"], "compile_failed")

            # 4. Feature 2: Threat Modeling & Attack Paths
            self.assertEqual(client.get(f"/api/threat-model/{scan_id}", headers=alice_headers).status_code, 404)

            tm_res = client.post(f"/api/threat-model/generate/{scan_id}", headers=alice_headers)
            self.assertEqual(tm_res.status_code, 200, tm_res.text)
            tm = tm_res.json()
            entry_names = {ep["name"] for ep in tm["entry_points"]}
            self.assertTrue({"deposit", "withdraw", "emergencyWithdraw", "setOwner"}.issubset(entry_names))
            state_names = {sv["name"] for sv in tm["sensitive_state_variables"]}
            self.assertTrue({"owner", "balances"}.issubset(state_names))
            self.assertGreater(len(tm["nodes"]), 4)
            self.assertGreater(len(tm["edges"]), 3)
            classifications = {ap["classification"] for ap in tm["attack_paths"]}
            self.assertIn("confirmed_finding_backed", classifications)
            self.assertIn("theoretical_attack_path", classifications)

            # Persisted retrieval matches
            tm_get = client.get(f"/api/threat-model/{scan_id}", headers=alice_headers)
            self.assertEqual(tm_get.status_code, 200)
            self.assertEqual(tm_get.json()["id"], tm["id"])

            # 5. Feature 3: Advanced Security Analytics Dashboard
            # Mark one finding as false_positive to verify triage analytics
            fp_finding = detectors["missing-zero-check"]
            fp_res = client.patch(
                f"/api/scans/{scan_id}/findings/{fp_finding['id']}",
                headers=alice_headers,
                json={"status": "false_positive"},
            )
            self.assertEqual(fp_res.status_code, 200)

            analytics_res = client.get("/api/dashboard/analytics", headers=alice_headers)
            self.assertEqual(analytics_res.status_code, 200, analytics_res.text)
            data = analytics_res.json()
            self.assertEqual(data["summary"]["total_contracts_analyzed"], 1)
            self.assertEqual(data["summary"]["total_scans"], 2)
            self.assertEqual(data["summary"]["false_positives"], 1)
            self.assertEqual(data["summary"]["fixed_findings"], 1)
            self.assertEqual(data["remediation_stats"]["total_patches"], 2)
            self.assertEqual(data["remediation_stats"]["accepted"], 1)
            self.assertEqual(data["remediation_stats"]["rejected"], 1)
            self.assertEqual(len(data["contract_comparison"]), 1)
            self.assertLess(data["contract_comparison"][0]["risk_delta"], 0)
            self.assertEqual(len(data["risk_score_trends"]), 2)

            # Filter by severity=Critical
            crit_only = client.get("/api/dashboard/analytics?severity=Critical", headers=alice_headers).json()
            self.assertGreaterEqual(crit_only["summary"]["critical_count"], 1)
            self.assertEqual(
                sum(x["count"] for x in crit_only["severity_breakdown"] if x["name"] != "Critical"),
                0,
            )

            # Filter by future date -> clean empty result
            future_only = client.get("/api/dashboard/analytics?start_date=2099-01-01", headers=alice_headers).json()
            self.assertEqual(future_only["summary"]["total_scans"], 0)

            # Bob's analytics remain completely isolated (0)
            bob_analytics = client.get("/api/dashboard/analytics", headers=bob_headers).json()
            self.assertEqual(bob_analytics["summary"]["total_scans"], 0)

            # Invalid ID error handling
            self.assertEqual(client.get("/api/threat-model/not-an-id", headers=alice_headers).status_code, 400)
            self.assertEqual(
                client.post(
                    "/api/autofix/generate",
                    headers=alice_headers,
                    json={"scan_id": "bad-id", "finding_id": "123"},
                ).status_code,
                400,
            )

    def test_delegate_lottery_and_secure_contracts(self):
        delegate_code = (REPO_ROOT / "contracts" / "vulnerable" / "DelegateProxyBug.sol").read_text(encoding="utf-8")
        lottery_code = (REPO_ROOT / "contracts" / "vulnerable" / "LotteryTimestamp.sol").read_text(encoding="utf-8")
        secure_code = (REPO_ROOT / "contracts" / "secure" / "SecureVault.sol").read_text(encoding="utf-8")

        with TestClient(app) as client:
            reg = client.post(
                "/api/auth/register",
                json={"name": "Charlie Tester", "email": "charlie@example.com", "password": "password123"},
            )
            self.assertEqual(reg.status_code, 201, reg.text)
            headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

            # DelegateProxyBug -> AutoFix controlled-delegatecall + Threat Model
            d_scan = client.post(
                "/api/scans/paste",
                headers=headers,
                json={"filename": "DelegateProxyBug.sol", "source_code": delegate_code},
            ).json()
            d_detectors = {f["detector"]: f for f in d_scan["findings"]}
            self.assertIn("controlled-delegatecall", d_detectors)
            d_patch = client.post(
                "/api/autofix/generate",
                headers=headers,
                json={"scan_id": d_scan["id"], "finding_id": d_detectors["controlled-delegatecall"]["id"]},
            ).json()
            self.assertIn("trustedImplementation", d_patch["patched_code"])
            self.assertEqual(d_patch["post_patch_analysis"]["original_finding_status"], "resolved")

            # LotteryTimestamp -> AutoFix calls-loop + Threat Model
            l_scan = client.post(
                "/api/scans/paste",
                headers=headers,
                json={"filename": "LotteryTimestamp.sol", "source_code": lottery_code},
            ).json()
            l_detectors = {f["detector"]: f for f in l_scan["findings"]}
            self.assertIn("calls-loop", l_detectors)
            l_patch = client.post(
                "/api/autofix/generate",
                headers=headers,
                json={"scan_id": l_scan["id"], "finding_id": l_detectors["calls-loop"]["id"]},
            ).json()
            self.assertIn("pendingWithdrawals", l_patch["patched_code"])
            self.assertEqual(l_patch["post_patch_analysis"]["original_finding_status"], "resolved")

            # SecureVault -> Threat Model should contain zero confirmed finding paths
            s_scan = client.post(
                "/api/scans/paste",
                headers=headers,
                json={"filename": "SecureVault.sol", "source_code": secure_code},
            ).json()
            self.assertEqual(s_scan["risk_score"], 0)
            s_tm = client.post(f"/api/threat-model/generate/{s_scan['id']}", headers=headers).json()
            self.assertTrue(all(p["classification"] == "theoretical_attack_path" for p in s_tm["attack_paths"]))

    def test_security_hardening(self):
        with TestClient(app) as client:
            # 1. Security headers on API responses
            health = client.get("/api/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(health.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(health.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
            self.assertEqual(health.headers.get("Cache-Control"), "no-store")

            # 2. Crafted JWT with non-ObjectId sub must return 401 (never 500)
            bad_sub_token = create_access_token({"sub": "not-a-valid-objectid"})
            r_bad_jwt = client.get("/api/auth/me", headers={"Authorization": f"Bearer {bad_sub_token}"})
            self.assertEqual(r_bad_jwt.status_code, 401)

            # 3. >72 byte password must fail cleanly with 422 (never 500 ValueError)
            r_long_pw = client.post(
                "/api/auth/register",
                json={"name": "Long PW", "email": "longpw@example.com", "password": "A" * 80},
            )
            self.assertEqual(r_long_pw.status_code, 422)

            # 4. Register clean user & test HTML report XSS escaping + CSP
            reg = client.post(
                "/api/auth/register",
                json={"name": "Sec Tester", "email": "sectest@example.com", "password": "password123"},
            )
            self.assertEqual(reg.status_code, 201, reg.text)
            headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

            xss_contract = (
                "// <script>alert('xss')</script>\n"
                "pragma solidity ^0.7.0;\n"
                "contract XssTest { function bad() external { tx.origin; } }\n"
            )
            scan = client.post(
                "/api/scans/paste",
                headers=headers,
                json={"filename": "<img src=x onerror=alert(1)>.sol", "source_code": xss_contract},
            )
            self.assertEqual(scan.status_code, 200, scan.text)
            scan_id = scan.json()["id"]
            self.assertNotIn("<", scan.json()["filename"])

            html_rep = client.get(f"/api/scans/{scan_id}/report?format=html", headers=headers)
            self.assertEqual(html_rep.status_code, 200)
            self.assertIn("default-src 'none'", html_rep.headers.get("Content-Security-Policy", ""))
            self.assertNotIn("<script>alert('xss')</script>", html_rep.text)

            # 5. ReDoS / regex metacharacters in analytics contract filter & invalid history scan_id
            redos_res = client.get("/api/dashboard/analytics?contract=(a+)+$", headers=headers)
            self.assertEqual(redos_res.status_code, 200)
            self.assertEqual(client.get("/api/autofix/history?scan_id=bad", headers=headers).status_code, 400)

            # 6. Login rate limiting triggers 429 after threshold
            statuses = []
            for _ in range(18):
                resp = client.post(
                    "/api/auth/login",
                    json={"email": "sectest@example.com", "password": "wrongpassword"},
                )
                statuses.append(resp.status_code)
            self.assertIn(429, statuses)


if __name__ == "__main__":
    unittest.main(verbosity=2)
