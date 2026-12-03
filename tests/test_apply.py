import json
from pathlib import Path
import tempfile
import unittest

from apply.apply import check_patch_paths, verify_artifact

POLICY = {"enabled": True, "allow_bash": True, "blocked_paths": [".github/**", "**/*.test.*"],
          "max_attempts": 2, "max_tokens": 1000, "timeout_seconds": 900, "budget_cents": 300}

PATCH = """diff --git a/src/app.ts b/src/app.ts
--- a/src/app.ts
+++ b/src/app.ts
@@ -1 +1 @@
-old
+new
diff --git a/go.sum b/go.sum
--- a/go.sum
+++ b/go.sum
@@ -1 +1 @@
-x
+y
"""


class ApplyArtifactTests(unittest.TestCase):
    def artifact(self, tmp, patch=PATCH, provenance=None):
        root = Path(tmp)
        (root / "repair.patch").write_text(patch)
        (root / "provenance.json").write_text(json.dumps(provenance or {
            "pr": 7, "head": "a" * 40, "validation_run": 99, "base": "b" * 40, "attempt": 1,
        }))
        return root

    def test_verify_artifact_accepts_a_matching_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.artifact(tmp)
            path = verify_artifact({"REPAIR_ARTIFACT": str(root)}, 7, "a" * 40, "99")
            self.assertEqual(path, root / "repair.patch")

    def test_verify_artifact_rejects_mismatched_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.artifact(tmp)
            with self.assertRaisesRegex(ValueError, "provenance"):
                verify_artifact({"REPAIR_ARTIFACT": str(root)}, 8, "a" * 40, "99")

    def test_verify_artifact_rejects_credential_looking_patch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.artifact(tmp, patch=PATCH + "+ghp_abcdefghijklmnopqrstuvwxyz\n")
            with self.assertRaisesRegex(ValueError, "credential"):
                verify_artifact({"REPAIR_ARTIFACT": str(root)}, 7, "a" * 40, "99")

    def test_check_patch_paths_lists_changed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.artifact(tmp)
            self.assertEqual(check_patch_paths(root / "repair.patch", POLICY),
                             ["src/app.ts", "go.sum"])

    def test_check_patch_paths_rejects_blocked_paths(self):
        patch = PATCH + "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = self.artifact(tmp, patch=patch)
            with self.assertRaisesRegex(ValueError, "blocked or unsafe"):
                check_patch_paths(root / "repair.patch", POLICY)

    def test_check_patch_paths_rejects_binary_and_empty_patches(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = ("diff --git a/logo.png b/logo.png\nnew file mode 100644\n"
                      "index 0000000..1111111\nBinary files /dev/null and b/logo.png differ\n")
            root = self.artifact(tmp, patch=binary)
            with self.assertRaisesRegex(ValueError, "Binary"):
                check_patch_paths(root / "repair.patch", POLICY)
        with tempfile.TemporaryDirectory() as tmp2:
            root2 = self.artifact(tmp2, patch="---\n")
            with self.assertRaisesRegex(ValueError, "parsable"):
                check_patch_paths(root2 / "repair.patch", POLICY)


if __name__ == "__main__":
    unittest.main()


class ApproveNewRunsTests(unittest.TestCase):
    def test_pending_runs_on_the_new_head_are_approved(self):
        from apply.apply import approve_new_runs
        runs = [
            {"id": 11, "conclusion": "action_required"},
            {"id": 12, "conclusion": "action_required"},
            {"id": 13, "conclusion": "success"},
        ]
        posted = []

        class Fake:
            def pages(self, path, **query):
                assert path == "actions/runs"
                assert query.get("branch") == "dependabot/npm/x" and query.get("head_sha") == "c" * 40
                return iter(runs)

            def request(self, path, body=None, **kwargs):
                assert kwargs.get("method") == "POST"
                posted.append(path)
                return None

        approved = approve_new_runs(Fake(), "dependabot/npm/x", "c" * 40, attempts=1)
        self.assertEqual(approved, [11, 12])
        self.assertEqual(posted, ["actions/runs/11/approve", "actions/runs/12/approve"])

    def test_gives_up_quietly_when_no_run_waits(self):
        from apply.apply import approve_new_runs

        class Fake:
            def pages(self, path, **query):
                return iter([{"id": 14, "conclusion": "success"}])

            def request(self, path, body=None, **kwargs):
                raise AssertionError(path)

        self.assertEqual(approve_new_runs(Fake(), "dependabot/npm/x", "c" * 40, attempts=2, delay=0), [])
