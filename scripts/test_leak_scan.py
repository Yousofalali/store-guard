"""Secret-scan gate regressions. Run: python -m unittest discover -s scripts -p 'test_leak_scan.py'.

Every token below is assembled at runtime so this file never contains one literally
(the scanner must stay clean on its own repository).
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
REPO = Path(__file__).resolve().parents[1]
SCANNER_REL = "scripts/leak_scan.py"
SCRIPT = REPO / SCANNER_REL
sys.path.insert(0, str(SCRIPT.parent))
import leak_scan  # noqa: E402

HOOK = REPO / ".githooks" / "pre-push"


def tok(*parts):
    return "".join(parts)


R36 = "Zq7Lm2Xv9Rt4Bn8Kw3Hy6Jd1Fs5Gp0Ac4EeU"
assert len(R36) == 36
GH = tok("gh", "p_", R36)
AWS = tok("AK", "IA", "Q3V7W2XK9LMN4PRT")
STRIPE = tok("sk", "_live_", "51Hc", R36[:24])
SLACK = tok("xo", "xb-", "2814539012-", R36[:24])
GOOGLE = tok("AI", "za", "Sy", R36[:33])
RESEND = tok("re", "_", "Ab3dE6gH", "_", R36[:24])
ANTHROPIC = tok("sk-", "ant-", "api03-", R36 * 3)
PEM = tok("-----BEGIN ", "OPENSSH PRIVATE", " KEY-----")
DB_PASSWORD = "n7Qx2Lr9Vb4Kp"
DB = tok("postgres", "ql://app:", DB_PASSWORD, "@db.internal:5432/prod")
GENERIC = tok("q8Z1v", "R7xL3m", "N9tK2wB5yH4")


def findings_for(text, path="notes.md"):
    return leak_scan.scan_text(path, text)


class ScanTextTests(unittest.TestCase):
    def test_each_token_format_is_found_once_with_its_rule(self):
        cases = {
            "github-token": GH, "aws-access-key-id": AWS, "stripe-live-key": STRIPE,
            "slack-token": SLACK, "google-api-key": GOOGLE, "resend-api-key": RESEND,
            "anthropic-api-key": ANTHROPIC, "private-key": PEM, "database-url-password": DB,
        }
        for rule, secret in cases.items():
            with self.subTest(rule=rule):
                found = findings_for(f"config line: {secret}\n")
                self.assertIn(rule, [f["rule"] for f in found])
                self.assertEqual(found[0]["line"], 1)

    def test_generic_assignment_needs_a_secret_name_and_a_random_value(self):
        self.assertEqual([f["rule"] for f in findings_for(f'api_key = "{GENERIC}"')], ["generic-secret-assignment"])
        self.assertEqual(findings_for(f'display_name = "{GENERIC}"'), [])
        self.assertEqual(findings_for('api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"'), [])

    def test_documentation_placeholders_are_not_findings(self):
        text = "\n".join([
            "postgres://user:pass@localhost:5432/db",
            "postgresql://app:${DB_PASSWORD}@db:5432/app",
            "export OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxx",
            'GITHUB_PERSONAL_ACCESS_TOKEN: "ghp_xxxxxxxxxxxxxxxxxxxx"',
            'password = "your-password-goes-here-123"',
            "STRIPE_SECRET_KEY=<your stripe key>",
        ])
        self.assertEqual(findings_for(text), [])

    def test_preview_is_redacted(self):
        (finding,) = findings_for(f"token {GH}")
        self.assertEqual(finding["preview"], f"ghp_... ({len(GH)} chars)")
        self.assertNotIn(GH[4:], json.dumps(finding))

    def test_inline_allow_marker(self):
        self.assertEqual(findings_for(f"{AWS}  # leak-scan: allow (revoked test key)"), [])

    def test_secret_file_names(self):
        self.assertEqual(leak_scan.scan_path_name("config/.env")[0]["rule"], "secret-file-name")
        self.assertEqual(leak_scan.scan_path_name("keys/deploy.pem")[0]["rule"], "secret-file-name")
        self.assertEqual(leak_scan.scan_path_name("app/.env.example"), [])
        self.assertEqual(leak_scan.scan_path_name("docs/README.md"), [])

    def test_binary_and_oversized_content_is_skipped(self):
        self.assertIsNone(leak_scan.decode(b"\x89PNG\x00" + GH.encode()))
        self.assertIsNone(leak_scan.decode(b"a" * (leak_scan.MAX_BYTES + 1)))

    def test_pre_push_stdin_maps_to_new_commits_only(self):
        a, b = "a" * 40, "b" * 40
        self.assertEqual(leak_scan.pre_push_revs(f"refs/heads/x {a} refs/heads/x {b}\n"),
                         [a, f"^{b}", "--not", "--remotes"])
        self.assertEqual(leak_scan.pre_push_revs(f"refs/heads/x {a} refs/heads/x {'0' * 40}\n"),
                         [a, "--not", "--remotes"])
        self.assertEqual(leak_scan.pre_push_revs(f"(delete) {'0' * 40} refs/heads/x {b}\n"), [])

    def test_the_gate_files_are_not_gitignored(self):
        # A gate that cannot be committed protects nothing.
        paths = [SCANNER_REL, "scripts/test_leak_scan.py", ".githooks/pre-push", ".leakscan-allow"]
        result = subprocess.run(["git", "-C", str(REPO), "check-ignore", *paths], capture_output=True, text=True)
        self.assertEqual(result.stdout.strip(), "", "ignored: " + result.stdout)

    def test_the_scanner_and_these_tests_are_clean(self):
        for path in (SCRIPT, Path(__file__), HOOK):
            self.assertEqual(leak_scan.scan_text(path.name, path.read_text(encoding="utf-8")), [], path)


class GitIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.remote = base / "remote.git"
        self.repo = base / "work"
        self.env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.remote)], check=True, env=self.env)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.repo)], check=True, env=self.env)
        (self.repo / SCANNER_REL).parent.mkdir(parents=True)
        shutil.copy(SCRIPT, self.repo / SCANNER_REL)
        (self.repo / ".githooks").mkdir()
        shutil.copy(HOOK, self.repo / ".githooks" / "pre-push")
        os.chmod(self.repo / ".githooks" / "pre-push", 0o755)
        self.git("remote", "add", "origin", str(self.remote))
        self.git("config", "core.hooksPath", ".githooks")

    def git(self, *args, check=True):
        return subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True, text=True,
                              env=self.env, check=check)

    def commit(self, name, content, message):
        (self.repo / name).write_text(content, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def scan(self, *args, stdin=None):
        return subprocess.run([sys.executable, "-B", str(self.repo / SCANNER_REL), "--root",
                               str(self.repo), *args], capture_output=True, text=True, input=stdin, env=self.env)

    def remote_head(self):
        out = subprocess.run(["git", "--git-dir", str(self.remote), "rev-parse", "--verify", "-q", "main"],
                             capture_output=True, text=True, env=self.env)
        return out.stdout.strip() or None

    def test_worktree_scan_exit_codes_and_json(self):
        self.commit("notes.md", "nothing here\n", "clean")
        clean = self.scan()
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertIn("clean (tracked files)", clean.stdout)

        self.commit("deploy.md", f"use {STRIPE} for billing\n", "leak")
        dirty = self.scan("--json")
        self.assertEqual(dirty.returncode, 1)
        report = json.loads(dirty.stdout)
        self.assertEqual([(f["path"], f["line"], f["rule"]) for f in report["findings"]],
                         [("deploy.md", 1, "stripe-live-key")])
        self.assertNotIn(STRIPE, dirty.stdout + dirty.stderr)

        (self.repo / ".leakscan-allow").write_text("# reviewed\ndeploy.md\n", encoding="utf-8")
        self.assertEqual(self.scan().returncode, 0)
        self.assertEqual(self.scan("--rev", "nope..HEAD").returncode, 2)

    def test_history_scan_finds_a_secret_that_was_removed_later(self):
        first = self.commit("notes.md", "nothing here\n", "clean")
        self.commit("notes.md", f"temp {GH}\n", "oops")
        self.commit("notes.md", "nothing here\n", "remove it again")
        self.assertEqual(self.scan().returncode, 0)  # the tree is clean...
        history = self.scan("--rev", f"{first}..HEAD")
        self.assertEqual(history.returncode, 1)  # ...but the pushed history is not
        self.assertIn("notes.md:1: github-token: ghp_...", history.stdout)

    def test_pre_push_hook_blocks_only_new_leaking_commits(self):
        first = self.commit("notes.md", "nothing here\n", "clean")
        pushed = self.git("push", "-q", "origin", "main", check=False)
        self.assertEqual(pushed.returncode, 0, pushed.stderr)
        self.assertEqual(self.remote_head(), first)

        self.commit("infra.md", f"aws {AWS}\n", "leak")
        refused = self.git("push", "-q", "origin", "main", check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("aws-access-key-id", refused.stdout + refused.stderr)
        self.assertEqual(self.remote_head(), first)

        # The same refs on stdin, scanned directly: only commits after the remote head count.
        head = self.git("rev-parse", "HEAD").stdout.strip()
        stdin = f"refs/heads/main {head} refs/heads/main {first}\n"
        self.assertEqual(self.scan("--pre-push", stdin=stdin).returncode, 1)
        self.assertEqual(self.scan("--pre-push", stdin=f"refs/heads/main {first} refs/heads/main {first}\n").returncode, 0)


if __name__ == "__main__":
    unittest.main()
