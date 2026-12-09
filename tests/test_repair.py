import base64
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from unittest.mock import patch
from repair.propose import (attempt_number, blocked, build_prompt, collect_log_excerpt,
                            collect_patch, is_transient_failure, job_log_tail, matches,
                            read_policy, verified_job, write_request, vibe_usage)


class FakeGitHub:
    def __init__(self, policy):
        self.requests = []
        self.policy = policy

    def request(self, endpoint):
        self.requests.append(endpoint)
        if endpoint.startswith("contents/.github/autorepo-repair.json"):
            content = base64.b64encode(json.dumps(self.policy).encode()).decode()
            return {"content": content}
        raise AssertionError(f"Unexpected endpoint: {endpoint}")

    def pages(self, endpoint, key, **filters):
        return []


class BlocklistTests(unittest.TestCase):
    def test_glob_segments_and_double_star(self):
        self.assertTrue(matches(".github/workflows/ci.yml", ".github/**"))
        self.assertTrue(matches("src/deep/a.test.ts", "**/*.test.*"))
        self.assertTrue(matches("package.json", "package.json"))
        self.assertFalse(matches("nested/package.json", "*"))
        self.assertTrue(matches("package.json", "*"))
        self.assertTrue(matches("a/b/c.txt", "**"))
        self.assertFalse(matches("src/index.ts", "src/*.js"))

    def test_blocked_paths_drive_the_check(self):
        policy = {"blocked_paths": [".github/**", "**/*.test.*", "package.json"]}
        for path in (".github/workflows/ci.yml", "src/example.test.ts", "package.json"):
            with self.subTest(path=path):
                self.assertTrue(blocked(path, policy))
        for path in ("src/index.ts", "pnpm-lock.yaml", "README.md"):
            with self.subTest(path=path):
                self.assertFalse(blocked(path, policy))

    def test_policy_validation(self):
        client = FakeGitHub({"enabled": True, "allow_bash": True,
                             "blocked_paths": [".github/**"],
                             **{key: 1 for key in ("max_attempts", "max_tokens",
                                                   "timeout_seconds", "budget_cents")}})
        policy = read_policy(client, "main")
        self.assertEqual(policy["blocked_paths"], [".github/**"])
        for mutation in ({"enabled": False}, {"allow_bash": "yes"},
                         {"blocked_paths": []}, {"blocked_paths": ".github/**"},
                         {"blocked_paths": [".github/**", 7]},
                         {"max_tokens": 2_000_000}, {"max_tokens": -1},
                         {"timeout_seconds": -1}, {"budget_cents": "5"}):
            with self.subTest(mutation=mutation):
                broken = {**client.policy, **mutation}
                self.assertRaises(ValueError, read_policy, FakeGitHub(broken), "main")
        uncapped = read_policy(FakeGitHub({**client.policy, "max_tokens": 0, "timeout_seconds": 0}), "main")
        self.assertEqual(uncapped["max_tokens"], 0)
        self.assertEqual(uncapped["timeout_seconds"], 0)


class RepairRequestTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"enabled": True, "allow_bash": False, "blocked_paths": [".github/**"],
                       "max_attempts": 2, "max_tokens": 800,
                       "timeout_seconds": 300, "budget_cents": 50}

    def test_prompt_states_the_blocklist_and_hints(self):
        client = FakeGitHub(self.policy)
        client.request = lambda endpoint: ({"content": base64.b64encode(json.dumps(self.policy).encode()).decode()}
                                           if endpoint.startswith("contents/.github/autorepo-repair.json")
                                           else {"behind_by": 0, "ahead_by": 2,
                                                 "files": [{"filename": "package.json",
                                                            "patch": "+\"x\": \"1\""}]})
        env = {"REPAIR_PATHS": "src/a.ts src/b.ts src/a.ts", "REPAIR_DIAGNOSIS":
               "The upgrade renamed the exported helper."}
        prompt = build_prompt(client, env, "base", "head", 42, self.policy)
        self.assertIn(json.dumps(self.policy["blocked_paths"]), prompt)
        self.assertIn(json.dumps(["src/a.ts", "src/b.ts"]), prompt)
        self.assertIn("GitHub Actions run 42", prompt)
        self.assertIn("renamed the exported helper", prompt)
        self.assertIn("Dependency changes:", prompt)
        self.assertIn("Do not fetch anything over the network", prompt)
        self.assertIn("Do not read the lockfile", prompt)

    def test_prompt_states_the_time_and_price_budget(self):
        client = FakeGitHub(self.policy)
        client.request = lambda endpoint: ({"content": base64.b64encode(json.dumps(self.policy).encode()).decode()}
                                           if endpoint.startswith("contents/.github/autorepo-repair.json")
                                           else {"behind_by": 0, "ahead_by": 2,
                                                 "files": [{"filename": "package.json",
                                                            "patch": "+\"x\": \"1\""}]})
        env = {"REPAIR_PATHS": "", "REPAIR_DIAGNOSIS": "The upgrade renamed the exported helper."}
        prompt = build_prompt(client, env, "base", "head", 42, self.policy)
        self.assertIn("about 5 minutes or $0.5 of model usage", prompt)
        self.assertIn("the diff at that point is still collected", prompt)
        uncapped = {**self.policy, "timeout_seconds": 0}
        prompt = build_prompt(client, env, "base", "head", 42, uncapped)
        self.assertIn("the runner's job limit or $0.5", prompt)

    def test_prompt_carries_the_full_dependency_diff_up_to_the_budget(self):
        client = FakeGitHub(self.policy)
        client.request = lambda endpoint: ({"content": base64.b64encode(json.dumps(self.policy).encode()).decode()}
                                           if endpoint.startswith("contents/.github/autorepo-repair.json")
                                           else {"behind_by": 0, "ahead_by": 2,
                                                 "files": [{"filename": "package.json",
                                                            "patch": "x" * 70_000}]})
        env = {"REPAIR_PATHS": "", "REPAIR_DIAGNOSIS": "The upgrade renamed the exported helper."}
        prompt = build_prompt(client, env, "base", "head", 42, self.policy)
        self.assertIn("x" * 60_000, prompt)
        self.assertNotIn("x" * 60_001, prompt)

    def test_hints_and_diagnosis_are_validated(self):
        client = FakeGitHub(self.policy)
        env = {"REPAIR_PATHS": ".github/workflows/ci.yml", "REPAIR_DIAGNOSIS": "x" * 20}
        self.assertRaises(ValueError, build_prompt, client, env, "base", "head", 1, self.policy)
        env = {"REPAIR_PATHS": "", "REPAIR_DIAGNOSIS": "short"}
        self.assertRaises(ValueError, build_prompt, client, env, "base", "head", 1, self.policy)

    def test_request_files_carry_budgets_and_tool_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            env = {"REPAIR_PROMPT": str(Path(folder) / "prompt.txt"),
                   "REPAIR_ARGS": str(Path(folder) / "args")}
            write_request(env, "repair the code", self.policy)
            self.assertEqual((Path(env["REPAIR_PROMPT"])).read_text(), "repair the code")
            args = (Path(env["REPAIR_ARGS"])).read_text().split()
            self.assertEqual(args[:2], ["--agent", "auto-approve"])
            self.assertEqual(args[args.index("--max-tokens") + 1], "800")
            self.assertEqual(args[args.index("--max-price") + 1], "0.5")
            self.assertIn("bash", args)
            with_bash = {**self.policy, "allow_bash": True}
            write_request(env, "repair the code", with_bash)
            self.assertNotIn("bash", (Path(env["REPAIR_ARGS"])).read_text().split())

    def test_zero_budgets_omit_their_cli_caps(self):
        with tempfile.TemporaryDirectory() as folder:
            env = {"REPAIR_PROMPT": str(Path(folder) / "prompt.txt"),
                   "REPAIR_ARGS": str(Path(folder) / "args")}
            write_request(env, "repair the code", {**self.policy, "max_tokens": 0, "timeout_seconds": 0})
            args = (Path(env["REPAIR_ARGS"])).read_text().split()
            self.assertNotIn("--max-tokens", args)
            self.assertNotIn("--time-limit", args)
            self.assertIn("--max-price", args)

    def test_attempt_limit_counts_previous_runs(self):
        client = FakeGitHub({**self.policy, "max_attempts": 4})
        client.pages = lambda endpoint, key, **filters: [
            {"id": 1, "display_title": "Autorepo repair #7 h b", "run_attempt": 2},
            {"id": 2, "display_title": "Autorepo repair #7 h b", "run_attempt": 1},
            {"id": 9, "display_title": "Autorepo repair #7 h b", "run_attempt": 1},
        ]
        env = {"GITHUB_RUN_ID": "5", "REPAIR_PR": "7", "GITHUB_RUN_ATTEMPT": "1"}
        capped = client.policy
        self.assertEqual(attempt_number(client, env, "b", "b", "h", ".github/workflows/r.yml",
                                        capped), 4)
        env["GITHUB_RUN_ID"] = "10"
        self.assertRaises(ValueError, attempt_number, client, env, "b", "b", "h",
                          ".github/workflows/r.yml", capped)


class CollectPatchTests(unittest.TestCase):
    policy = {"blocked_paths": [".github/**", "**/*.test.*"]}

    def fixture(self):
        root = tempfile.TemporaryDirectory(prefix="autorepo-test-")
        self.addCleanup(root.cleanup)
        candidate = Path(root.name) / "candidate"
        candidate.mkdir()
        git = ["git", "-C", candidate, "-c", "user.name=Autorepo", "-c", "user.email=ci@example.invalid"]
        subprocess.run([*git, "init", "-q"], check=True)
        for name, body in {"src/index.ts": "export const value = 1;\n",
                           ".github/workflows/ci.yml": "name: CI\n",
                           "package.json": '{"name":"test"}\n'}.items():
            path = candidate / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        subprocess.run([*git, "add", "."], check=True)
        subprocess.run([*git, "commit", "-qm", "fixture"], check=True)
        return candidate

    def test_accepts_application_changes(self):
        candidate = self.fixture()
        (candidate / "src/index.ts").write_text("export const value = 2;\n")
        (candidate / "src/new.ts").write_text("export const created = true;\n")
        patch = collect_patch(str(candidate), "HEAD", self.policy)
        self.assertIn("diff --git a/src/index.ts b/src/index.ts", patch)
        self.assertIn("diff --git a/src/new.ts b/src/new.ts", patch)

    def test_rejects_blocked_paths_and_modes(self):
        for change in ("blocked-edit", "blocked-new", "blocked-delete", "mode", "untouched"):
            candidate = self.fixture()
            if change == "blocked-edit":
                (candidate / ".github/workflows/ci.yml").write_text("name: Evil\n")
            elif change == "blocked-new":
                (candidate / ".github/workflows/evil.yml").write_text("on: push\n")
            elif change == "blocked-delete":
                (candidate / ".github/workflows/ci.yml").unlink()
            elif change == "mode":
                (candidate / "src/index.ts").chmod(0o755)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "blocked path|mode|no text changes"):
                collect_patch(str(candidate), "HEAD", self.policy)

    def test_deletion_of_application_files_is_allowed(self):
        candidate = self.fixture()
        (candidate / "src/index.ts").unlink()
        patch = collect_patch(str(candidate), "HEAD", self.policy)
        self.assertIn("diff --git a/src/index.ts b/src/index.ts", patch)
        self.assertIn("deleted file", patch)

    def test_diff_is_taken_against_the_verified_head(self):
        candidate = self.fixture()
        head = subprocess.check_output(["git", "-C", candidate, "rev-parse", "HEAD"],
                                       text=True).strip()
        git = ["git", "-C", candidate, "-c", "user.name=Autorepo", "-c", "user.email=ci@example.invalid"]
        (candidate / "src/index.ts").write_text("export const value = 2;\n")
        subprocess.run([*git, "add", "src/index.ts"], check=True)
        subprocess.run([*git, "commit", "-qm", "vibe commit"], check=True)
        (candidate / "src/index.ts").write_text("export const value = 3;\n")
        env_patch = collect_patch(str(candidate), head, self.policy)
        self.assertIn("value = 3", env_patch)
        self.assertEqual(env_patch.count("diff --git"), 1)

    def test_usage_is_read_from_the_vibe_export(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(vibe_usage(folder), {})
            (Path(folder) / "export.json").write_text(json.dumps(
                {"model": "mistral", "usage": {"prompt_tokens": 5}, "cost": 0.01}))
            self.assertEqual(vibe_usage(folder), {"model": "mistral",
                                                 "usage": {"prompt_tokens": 5}, "cost": 0.01})


if __name__ == "__main__":
    unittest.main()


class TransientFailureTests(unittest.TestCase):
    def test_provider_502_and_validation_errors_are_transient(self):
        self.assertTrue(is_transient_failure("Error: Response validation failed: body.data.id Field required ... raw_status_code': 502"))
        self.assertTrue(is_transient_failure("... 503 Service Unavailable ..."))
        self.assertFalse(is_transient_failure("Error: The repair touched a blocked path: .github/workflows/ci.yml"))
        self.assertFalse(is_transient_failure(""))

    def test_job_log_tail_is_sanitized_and_capped(self):
        class LogClient:
            api_url = "https://api.github.com"
            repository = "o/r"
            token = "t"

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return ("line\n" * 5000 + "key ghp_abcdefghijklmnop\n").encode()

        with patch("repair.propose.urlopen", return_value=FakeResponse()):
            tail = job_log_tail(LogClient(), 123, limit=2000)
        self.assertLessEqual(len(tail), 2000)
        self.assertNotIn("ghp_abcdefghijklmnop", tail)
        self.assertIn("[redacted]", tail)

    def test_log_excerpt_joins_failed_jobs(self):
        class LogClient:
            api_url = "https://api.github.com"
            repository = "o/r"
            token = "t"

        class FakeResponse:
            def __init__(self, text):
                self.text = text

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return self.text.encode()

        jobs = [{"id": 1, "name": "CI"}, {"id": 2, "name": "audit"}]
        with patch("repair.propose.urlopen", side_effect=[FakeResponse("boom-1"), FakeResponse("boom-2")]):
            excerpt = collect_log_excerpt(LogClient(), jobs)
        self.assertIn("### failed job: CI", excerpt)
        self.assertIn("boom-1", excerpt)
        self.assertIn("### failed job: audit", excerpt)


class VerifyGatePromptTests(unittest.TestCase):
    policy = {"enabled": True, "allow_bash": True, "blocked_paths": [".github/**"],
              "max_attempts": 2, "max_tokens": 1000, "timeout_seconds": 900, "budget_cents": 300}

    def client(self):
        client = FakeGitHub(self.policy)
        client.api_url = "https://api.github.com"
        client.repository = "o/r"
        client.token = "t"
        client.request = lambda endpoint: ({"content": base64.b64encode(json.dumps(self.policy).encode()).decode()}
                                           if endpoint.startswith("contents/.github/autorepo-repair.json")
                                           else {"behind_by": 0, "ahead_by": 2, "files": []})
        return client

    def test_prompt_includes_the_verification_gate(self):
        env = {"REPAIR_PATHS": "", "REPAIR_DIAGNOSIS": "build broke",
               "REPAIR_VERIFY": "pnpm -C packages/components build\npnpm -C packages/components test"}
        prompt = build_prompt(self.client(), env, "base", "head", 7, self.policy)
        self.assertIn("Verification gate", prompt)
        self.assertIn("pnpm -C packages/components test", prompt)
        self.assertIn("do NOT finish until every one of them exits 0", prompt)

    def test_prompt_includes_the_failing_log_excerpt(self):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b"error TS2345: Argument of type 'Buffer' is not assignable"

        env = {"REPAIR_PATHS": "", "REPAIR_DIAGNOSIS": "build broke"}
        jobs = [{"id": 9, "name": "CI"}]
        with patch("repair.propose.urlopen", return_value=FakeResponse()):
            prompt = build_prompt(self.client(), env, "base", "head", 7, self.policy, failed_jobs=jobs)
        self.assertIn("Failing CI log, sanitized tail", prompt)
        self.assertIn("TS2345", prompt)

    def test_oversized_verify_commands_are_rejected(self):
        env = {"REPAIR_PATHS": "", "REPAIR_DIAGNOSIS": "x", "REPAIR_VERIFY": "c" * 1300}
        with self.assertRaises(ValueError):
            build_prompt(self.client(), env, "base", "head", 7, self.policy)


class RepairInstructionTests(unittest.TestCase):
    policy = {"enabled": True, "allow_bash": True, "blocked_paths": [".github/**"],
              "max_attempts": 2, "max_tokens": 1000, "timeout_seconds": 900, "budget_cents": 300}

    def client(self):
        client = FakeGitHub(self.policy)
        client.request = lambda endpoint: ({"content": base64.b64encode(json.dumps(self.policy).encode()).decode()}
                                           if endpoint.startswith("contents/.github/autorepo-repair.json")
                                           else {"behind_by": 0, "ahead_by": 2, "files": []})
        return client

    def prompt(self):
        env = {"REPAIR_PATHS": "", "REPAIR_DIAGNOSIS": "build broke"}
        return build_prompt(self.client(), env, "base", "head", 7, self.policy)

    def test_prompt_demands_honest_gate_reporting(self):
        prompt = self.prompt()
        self.assertIn("Verification honesty", prompt)
        self.assertIn("Never claim the gates pass while any of them fails", prompt)
        self.assertIn("pre-existing on base", prompt)

    def test_prompt_makes_blocked_paths_absolute(self):
        prompt = self.prompt()
        self.assertIn("Blocked paths are absolute", prompt)
        self.assertIn("blocked: <path>", prompt)

    def test_prompt_requires_a_structured_final_summary(self):
        prompt = self.prompt()
        self.assertIn("Final summary", prompt)
        self.assertIn("what remains unverified", prompt)


class RepairContextClient:
    """Fake GitHub API for verified_job: repo, branch, PR, validation run, jobs."""

    def __init__(self, base_now, pr_head, dispatch_base):
        self.repository = "o/r"
        self.base_now = base_now
        self.pr_head = pr_head
        self.dispatch_base = dispatch_base

    def request(self, endpoint):
        if endpoint == "":
            return {"default_branch": "main"}
        if endpoint.startswith("branches/"):
            return {"commit": {"sha": self.base_now}}
        if endpoint.startswith("pulls/"):
            return {"state": "open", "draft": False, "base": {"ref": "main"},
                    "user": {"id": 49699333, "login": "dependabot[bot]"},
                    "head": {"sha": self.pr_head, "repo": {"full_name": "o/r"}}}
        if re.fullmatch(r"actions/runs/\d+", endpoint):
            return {"head_sha": self.dispatch_base, "head_branch": "main",
                    "conclusion": "failure", "event": "workflow_dispatch",
                    "path": ".github/workflows/main.yml",
                    "display_title": f"Autorepo #7 {self.pr_head} {self.dispatch_base} {'a' * 16}"}
        if endpoint.startswith("contents/.github/autorepo.json"):
            return {"content": base64.b64encode(
                json.dumps({"validation_workflow": "main.yml"}).encode()).decode()}
        raise AssertionError(f"Unexpected endpoint: {endpoint}")

    def pages(self, endpoint, key, **filters):
        if endpoint.endswith("/jobs"):
            return [{"name": "Lint, build and unit tests", "conclusion": "failure"}]
        if key == "workflow_runs" and endpoint.startswith("actions/workflows/"):
            return [{"head_sha": self.dispatch_base, "conclusion": "success"}]
        return []


def repair_env(dispatch_base, head):
    return {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": dispatch_base, "GITHUB_REPOSITORY": "o/r", "GH_TOKEN": "t",
            "REPAIR_PR": "7", "VALIDATION_RUN": "99", "REPAIR_HEAD": head,
            "REPAIRABLE_JOBS": "Lint, build and unit tests\ndependency-audit",
            "REPAIR_CONFIRM": "true",
            "GITHUB_WORKFLOW_REF": "o/r/.github/workflows/main.yml@abc",
            "GITHUB_RUN_ID": "1000"}


class VerifiedJobSalvageTests(unittest.TestCase):
    DISPATCH = "b" * 40
    MOVED = "c" * 40
    HEAD = "a" * 40

    def test_collect_tolerates_a_moved_base_when_the_head_is_stable(self):
        client = RepairContextClient(base_now=self.MOVED, pr_head=self.HEAD,
                                     dispatch_base=self.DISPATCH)
        branch, base, head, run_id, workflow, failed, base_moved = verified_job(
            client, repair_env(self.DISPATCH, self.HEAD), allow_base_move=True)
        self.assertEqual((branch, base, head), ("main", self.DISPATCH, self.HEAD))
        self.assertTrue(base_moved)

    def test_verify_and_prepare_still_reject_a_moved_base(self):
        client = RepairContextClient(base_now=self.MOVED, pr_head=self.HEAD,
                                     dispatch_base=self.DISPATCH)
        with self.assertRaisesRegex(ValueError, "base moved"):
            verified_job(client, repair_env(self.DISPATCH, self.HEAD))

    def test_collect_rejects_a_moved_head_even_when_base_move_is_allowed(self):
        client = RepairContextClient(base_now=self.MOVED, pr_head="d" * 40,
                                     dispatch_base=self.DISPATCH)
        with self.assertRaisesRegex(ValueError, "PR head moved"):
            verified_job(client, repair_env(self.DISPATCH, self.HEAD), allow_base_move=True)
