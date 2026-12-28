import base64
import json
import unittest
from urllib.error import HTTPError
from datetime import datetime, timezone
from unittest.mock import patch

from scheduler import (ACTIONS_BOT_ID, BOT_ID, MARKER, REPORT_MARKER, GitHub, auto_merge,
                       docker_pin_only_diff, identity, manifest_dependency_bump_only,
                       pin_only_workflow_diff, policy, queue_repair, reconcile, target_key)
from validate.verify import verify

BASE = "b" * 40
REPO = "example/project"
CONFIG = {
    "branch": "trunk", "validation_workflow": "checks.yml",
    "version_groups": {"production-patch": 4}, "retry_minutes": 15,
    "max_attempts": 2, "update_timeout_minutes": 60, "pause_for_critical": False,
}


def pr(number, group="production-patch-a1b2c3d4", user=BOT_ID):
    return {
        "number": number, "draft": False, "base": {"ref": "trunk", "sha": BASE},
        "user": {"id": user, "login": "dependabot[bot]"},
        "created_at": f"2026-01-{number:02d}T00:00:00Z",
        "head": {"ref": f"dependabot/gomod/{group}", "repo": {"full_name": REPO},
                 "sha": str(number) * 40},
    }


def alert(number, severity="CRITICAL"):
    return {
        "number": 1, "dependabotUpdate": {"pullRequest": {"number": number, "state": "OPEN"}},
        "securityAdvisory": {"ghsaId": "GHSA-aaaa-bbbb-cccc", "severity": severity},
        "securityVulnerability": {"firstPatchedVersion": {"identifier": "1.2"}},
    }


class FakeGitHub:
    repository = REPO

    def __init__(self, pulls, runs=(), behind=(), comments=None):
        self.pulls, self.runs, self.behind = pulls, runs, behind
        self.comments = comments or {}
        self.writes = []

    def pages(self, path, **query):
        if path == "pulls":
            return iter(self.pulls)
        if path.endswith("/comments"):
            return iter(self.comments.get(path, []))
        if path.endswith("/runs"):
            return (run for run in self.runs
                    if query.get("status", run["status"]) == run["status"]
                    and query.get("head_sha", run["head_sha"]) == run["head_sha"])
        if path.endswith("/statuses"):
            return iter([])
        raise AssertionError(path)

    def request(self, path, body=None, **kwargs):
        if body is not None:
            self.writes.append((path, body))
            return None
        if path.startswith("branches/"):
            return {"commit": {"sha": BASE}}
        if path.startswith("pulls/"):
            return {**next(pr for pr in self.pulls if pr["number"] == int(path.split("/")[1])),
                    "state": "open"}
        if path.startswith("compare/"):
            behind = any(f"...{n * 40}" in path for n in self.behind)
            status = "identical" if path == f"compare/{BASE}...{BASE}" else ("diverged" if behind else "ahead")
            return {"ahead_by": 1, "behind_by": behind, "status": status}
        raise AssertionError(path)


def run(candidate, *, status="completed", conclusion="success", base=BASE, targets=()):
    return {"head_sha": base, "id": 10, "display_title": identity(candidate, base, targets),
            "status": status, "conclusion": conclusion,
            "created_at": "2026-01-22T00:00:00Z", "updated_at": "2026-01-22T00:00:00Z"}


class GitHubTests(unittest.TestCase):
    @patch("scheduler.urlopen")
    def test_repository_metadata_url_has_no_trailing_slash(self, urlopen):
        client = GitHub(REPO, "test-token")
        urlopen.return_value.__enter__.return_value.read.return_value = b'{"default_branch":"trunk"}'
        result = client.request("")
        self.assertEqual(result, {"default_branch": "trunk"})
        self.assertEqual(urlopen.call_args.args[0].full_url,
                         f"{client.api_url}/repos/{REPO}")


class ReconcileTests(unittest.TestCase):
    def reconcile(self, github, alerts=(), config=CONFIG):
        messages = []
        reconcile(github, config, alerts, messages.append)
        return "\n".join(messages)

    def test_critical_precedes_regular_and_excludes_untrusted_pr(self):
        github = FakeGitHub([pr(1), pr(2), pr(3, user=42)])
        report = self.reconcile(github, [alert(2)])
        [(path, payload)] = github.writes
        self.assertEqual(path, "actions/workflows/checks.yml/dispatches")
        self.assertEqual(payload["inputs"]["pr"], "2")
        self.assertEqual(payload["inputs"]["advisories"], "GHSA-aaaa-bbbb-cccc")
        self.assertNotIn("PR #3", report)

    def test_pending_validation_on_old_base_prevents_dispatch(self):
        github = FakeGitHub([pr(1), pr(2)], [run(pr(2), base="a" * 40, status="in_progress",
                                                conclusion=None)])
        self.reconcile(github)
        self.assertFalse(github.writes)

    @patch("scheduler.sleep")
    def test_updates_only_selected_stale_branch(self, _sleep):
        github = FakeGitHub([pr(1), pr(2)], behind=("1", "2"))
        self.assertIn("branch update not confirmed", self.reconcile(github))
        self.assertEqual([p for p, _ in github.writes], [f"statuses/{'1' * 40}", "pulls/1/update-branch"])

    @patch("scheduler.sleep")
    def test_update_branch_race_is_retried_next_cycle(self, _sleep):
        class RacingGitHub(FakeGitHub):
            def request(self, path, body=None, **kwargs):
                if path == "pulls/1/update-branch":
                    raise HTTPError("403", 403, "Forbidden", None, None)
                return super().request(path, body, **kwargs)

        github = RacingGitHub([pr(1), pr(2)], behind=("1", "2"))
        report = self.reconcile(github)
        self.assertIn("branch update already in progress", report)
        self.assertIn(f"statuses/{'1' * 40}", [p for p, _ in github.writes])

    @patch("scheduler.sleep")
    def test_rejected_update_closes_the_conflicted_pr(self, _sleep):
        class ConflictingGitHub(FakeGitHub):
            def request(self, path, body=None, **kwargs):
                if path == "pulls/1/update-branch":
                    raise HTTPError("422", 422, "Unprocessable Entity", None, None)
                return super().request(path, body, **kwargs)

        github = ConflictingGitHub([pr(1), pr(2)], behind=("1", "2"))
        report = self.reconcile(github)
        self.assertIn("closed the conflicted PR", report)
        comments = [body for path, body in github.writes if path == "issues/1/comments"]
        self.assertEqual(len(comments), 1)
        self.assertIn("conflicts with", comments[0]["body"])
        self.assertIn(("pulls/1", {"state": "closed"}), github.writes)

    @patch("scheduler.sleep")
    def test_parked_pr_with_failure_marker_is_closed_once(self, _sleep):
        marker = {"context": MARKER, "state": "failure", "description": BASE,
                  "creator": {"id": ACTIONS_BOT_ID}, "updated_at": "2026-01-22T00:00:00Z"}

        class ParkedGitHub(FakeGitHub):
            def pages(self, path, **query):
                if path.endswith("/statuses"):
                    return iter([marker])
                return super().pages(path, **query)

        github = ParkedGitHub([pr(1), pr(2)], behind=("1", "2"))
        report = self.reconcile(github)
        self.assertIn("closed the conflicted PR", report)
        [comment] = [body for path, body in github.writes if path == "issues/1/comments"]
        self.assertIn("conflicts with", comment["body"])
        self.assertIn(("pulls/1", {"state": "closed"}), github.writes)

        # A second cycle with the comment already present closes without re-commenting.
        github = ParkedGitHub([pr(1), pr(2)], behind=("1", "2"), comments={
            "issues/1/comments": [{"user": {"id": ACTIONS_BOT_ID}, "body": comment["body"]}],
        })
        self.reconcile(github)
        self.assertNotIn("issues/1/comments", [p for p, _ in github.writes])
        self.assertIn(("pulls/1", {"state": "closed"}), github.writes)

    @patch("scheduler.sleep")
    def test_rejected_update_with_moved_head_does_not_close(self, _sleep):
        class ConflictingGitHub(FakeGitHub):
            def request(self, path, body=None, **kwargs):
                if path == "pulls/1/update-branch":
                    raise HTTPError("422", 422, "Unprocessable Entity", None, None)
                if path == "pulls/1" and body is None:
                    return {**pr(1), "state": "open", "head": {"ref": "dependabot/gomod/production-patch-a1b2c3d4",
                                                                "repo": {"full_name": REPO}, "sha": "a" * 40}}
                return super().request(path, body, **kwargs)

        github = ConflictingGitHub([pr(1), pr(2)], behind=("1", "2"))
        report = self.reconcile(github)
        self.assertIn("conflicted PR state changed", report)
        self.assertNotIn(("pulls/1", {"state": "closed"}), github.writes)
        self.assertNotIn("issues/1/comments", [p for p, _ in github.writes])

    @patch("scheduler.sleep")
    def test_dispatches_validation_for_updated_head_in_same_run(self, _sleep):
        candidate = pr(1)
        refreshed = {**candidate, "state": "open", "head": {**candidate["head"], "sha": "a" * 40}}

        class UpdatingGitHub(FakeGitHub):
            def request(self, path, body=None, **kwargs):
                if path == "pulls/1":
                    return next(observed)
                return super().request(path, body, **kwargs)

        observed = iter([{**candidate, "state": "open"}, refreshed])
        github = UpdatingGitHub([candidate, pr(2)], behind=("1", "2"))
        report = self.reconcile(github, config={**CONFIG, "publish_status": True})
        validation_status = next(body for path, body in github.writes if path == f"statuses/{'a' * 40}")
        self.assertEqual(validation_status["state"], "pending")
        [inputs] = [body["inputs"] for path, body in github.writes if path.endswith("/dispatches")]
        self.assertEqual((inputs["pr"], inputs["head"], inputs["base"]), ("1", "a" * 40, BASE))
        self.assertIn("PR #2 (P4): queued", report)

    def test_closes_empty_updated_pr_with_a_comment_and_continues_the_queue(self):
        candidate = pr(1)
        refreshed = {**candidate, "state": "open", "changed_files": 0,
                     "base": {**candidate["base"], "sha": BASE},
                     "head": {**candidate["head"], "sha": "a" * 40}}

        class EmptyUpdateGitHub(FakeGitHub):
            def pages(self, path, **query):
                if path == "issues/1/comments":
                    return iter([])
                return super().pages(path, **query)

            def request(self, path, body=None, **kwargs):
                if path == "pulls/1" and body is None:
                    return refreshed
                if path == f"compare/{BASE}...{'a' * 40}?per_page=1":
                    return {"ahead_by": 4, "behind_by": 0, "files": []}
                return super().request(path, body, **kwargs)

        github = EmptyUpdateGitHub([candidate, pr(2)], behind=("1",))
        report = self.reconcile(github)
        self.assertIn("PR #1: closed with a comment", report)
        comment, closure, validation = github.writes[-3:]
        self.assertEqual(comment[0], "issues/1/comments")
        self.assertIn("no changed files", comment[1]["body"])
        self.assertEqual(closure, ("pulls/1", {"state": "closed"}))
        self.assertEqual(validation[1]["inputs"]["pr"], "2")

    def test_closes_empty_pr_on_the_validated_path_before_merge(self):
        candidate = pr(1)
        refreshed = {**candidate, "state": "open", "changed_files": 0,
                     "base": {**candidate["base"], "sha": BASE}}

        class EmptyValidatedGitHub(FakeGitHub):
            def pages(self, path, **query):
                if path == "issues/1/comments":
                    return iter([])
                return super().pages(path, **query)

            def request(self, path, body=None, **kwargs):
                if path == "pulls/1" and body is None:
                    return refreshed
                if path == f"compare/{BASE}...{'1' * 40}?per_page=1":
                    return {"ahead_by": 1, "behind_by": 0, "files": []}
                return super().request(path, body, **kwargs)

        github = EmptyValidatedGitHub([candidate], [run(candidate)])
        report = self.reconcile(github)
        self.assertIn("PR #1: closed with a comment", report)
        self.assertEqual([path for path, _ in github.writes],
                         ["issues/1/comments", "pulls/1"])
        self.assertEqual(github.writes[-1], ("pulls/1", {"state": "closed"}))

    def test_failed_validation_does_not_block_backlog(self):
        github = FakeGitHub([pr(1), pr(2)], [run(pr(1), conclusion="failure")])
        report = self.reconcile(github)
        self.assertIn("validation failure", report)
        self.assertEqual(github.writes[0][1]["inputs"]["pr"], "2")

    def test_retry_budget_is_bound_to_validation_identity(self):
        first = run(pr(1), conclusion="timed_out")
        second = {**first, "id": 11}
        github = FakeGitHub([pr(1), pr(2)], [first, second])
        self.assertIn("budget exhausted", self.reconcile(github))
        self.assertEqual(github.writes[0][1]["inputs"]["pr"], "2")

    def test_success_on_old_base_cannot_be_reused(self):
        github = FakeGitHub([pr(1)], [run(pr(1), base="a" * 40)])
        self.reconcile(github)
        self.assertEqual(github.writes[0][1]["inputs"]["base"], BASE)

    def test_current_validation_reused_but_never_merges(self):
        github = FakeGitHub([pr(1)], [run(pr(1))])
        self.assertIn("ready for supervised review", self.reconcile(github))
        self.assertFalse(github.writes)

    def test_unavailable_alerts_are_reported(self):
        github = FakeGitHub([pr(1)])
        report = self.reconcile(github, None)
        self.assertIn("priority unknown", report)
        self.assertIn("alerts unavailable", report)

    def test_critical_without_fix_can_pause_versions(self):
        critical = alert(2)
        critical["dependabotUpdate"] = None
        critical["securityVulnerability"]["firstPatchedVersion"] = None
        github = FakeGitHub([pr(1)])
        report = self.reconcile(github, [critical], {**CONFIG, "pause_for_critical": True})
        self.assertIn("no known patch", report)
        self.assertIn("paused", report)
        self.assertFalse(github.writes)

    def test_head_status_is_bound_to_current_validation_run(self):
        github = FakeGitHub([pr(1)], [run(pr(1))])
        self.reconcile(github, config={**CONFIG, "publish_status": True})
        [(path, payload)] = github.writes
        self.assertEqual(path, f"statuses/{'1' * 40}")
        self.assertEqual(payload["context"], "autorepo/validation")
        self.assertEqual(payload["state"], "success")
        self.assertIn(BASE[:12], payload["description"])

    def test_auto_merge_rejects_non_strict_protection(self):
        class UnprotectedGitHub:
            def request(self, path):
                return {"required_status_checks": {
                    "strict": False, "checks": [{"context": "CI", "app_id": 15368}],
                }}
        github = FakeGitHub([pr(1)])
        config = {**CONFIG, "merge": {
            "method": "squash", "required_checks": ["CI"], "lockfiles": ["go.sum"],
        }}
        self.assertIn("strict GitHub Actions checks",
                      auto_merge(github, UnprotectedGitHub(), config, pr(1), BASE, 4))
        self.assertFalse(github.writes)

    def test_verification_rejects_different_workflow_revision(self):
        github = FakeGitHub([pr(1)])
        env = {
            "BASE_BRANCH": "trunk", "HEAD_SHA": "1" * 40, "BASE_SHA": BASE,
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/trunk",
            "GITHUB_SHA": "c" * 40, "PR": "1", "ADVISORIES": "", "VALIDATION_KEY": target_key(""),
        }
        with self.assertRaisesRegex(ValueError, "workflow revision"):
            verify(github, env)

    def test_repair_requires_the_configured_failure_and_a_passing_base(self):
        class RepairGitHub(FakeGitHub):
            def __init__(self, jobs):
                super().__init__([])
                self.jobs = jobs

            def pages(self, path, **query):
                if path.endswith("/jobs"):
                    return iter(self.jobs)
                if path == "actions/workflows/checks.yml/runs" and query.get("event") == "push":
                    return iter([{"head_sha": BASE, "conclusion": "success"}])
                return iter([])

        config = {**CONFIG, "repair": {
            "workflow": "repair.yml",
            "rules": [{"job": "compatibility", "step": "dependency API regression",
                       "paths": "src/client.ts", "diagnosis": "The locked API moved."}],
        }}
        jobs = [{"name": "compatibility", "conclusion": "failure", "steps": [
            {"name": "dependency API regression", "conclusion": "failure"},
        ]}]
        github = RepairGitHub(jobs)
        self.assertTrue(queue_repair(github, config, pr(1), BASE, run(pr(1), conclusion="failure"), print))
        self.assertEqual(github.writes[0][1]["inputs"]["head"], "1" * 40)
        github = RepairGitHub([{"name": "dependency-audit", "conclusion": "failure",
                                "steps": [{"name": "Scan locked dependencies", "conclusion": "failure"}]}])
        self.assertFalse(queue_repair(github, config, pr(1), BASE, run(pr(1), conclusion="failure"), print))
        self.assertFalse(github.writes)

    def test_repair_dispatches_when_base_has_no_push_ci_but_is_on_the_protected_branch(self):
        # Controller merges use GITHUB_TOKEN, which emits no push event: the base
        # commit has no CI run, but it is reachable from the protected branch.
        class NoPushCiGitHub(FakeGitHub):
            def __init__(self, jobs):
                super().__init__([])
                self.jobs = jobs

            def pages(self, path, **query):
                if path.endswith("/jobs"):
                    return iter(self.jobs)
                return iter([])

        config = {**CONFIG, "repair": {
            "workflow": "repair.yml",
            "rules": [{"job": "compatibility", "step": "dependency API regression",
                       "paths": "src/client.ts", "diagnosis": "The locked API moved."}],
        }}
        jobs = [{"name": "compatibility", "conclusion": "failure", "steps": [
            {"name": "dependency API regression", "conclusion": "failure"},
        ]}]
        github = NoPushCiGitHub(jobs)
        self.assertTrue(queue_repair(github, config, pr(1), BASE, run(pr(1), conclusion="failure"), print))
        self.assertEqual(github.writes[0][1]["inputs"]["pr"], "1")

    def test_repair_blocked_when_base_is_not_reachable_from_the_protected_branch(self):
        class DetachedBaseGitHub(FakeGitHub):
            def __init__(self, jobs):
                super().__init__([])
                self.jobs = jobs

            def pages(self, path, **query):
                if path.endswith("/jobs"):
                    return iter(self.jobs)
                return iter([])

            def request(self, path, body=None, **kwargs):
                if path.startswith("compare/"):
                    return {"status": "behind", "ahead_by": 0, "behind_by": 3}
                return super().request(path, body, **kwargs)

        config = {**CONFIG, "repair": {
            "workflow": "repair.yml",
            "rules": [{"job": "compatibility", "step": "dependency API regression",
                       "paths": "src/client.ts", "diagnosis": "The locked API moved."}],
        }}
        jobs = [{"name": "compatibility", "conclusion": "failure", "steps": [
            {"name": "dependency API regression", "conclusion": "failure"},
        ]}]
        github = DetachedBaseGitHub(jobs)
        self.assertFalse(queue_repair(github, config, pr(1), BASE, run(pr(1), conclusion="failure"), print))
        self.assertFalse(github.writes)

    def test_repair_picks_the_first_matching_rule_when_several_jobs_fail(self):
        class RepairGitHub(FakeGitHub):
            def __init__(self, jobs):
                super().__init__([])
                self.jobs = jobs

            def pages(self, path, **query):
                if path.endswith("/jobs"):
                    return iter(self.jobs)
                if path == "actions/workflows/checks.yml/runs" and query.get("event") == "push":
                    return iter([{"head_sha": BASE, "conclusion": "success"}])
                return iter([])

        config = {**CONFIG, "repair": {
            "workflow": "repair.yml",
            "rules": [{"job": "compatibility", "step": "dependency API regression",
                       "paths": "src/client.ts", "diagnosis": "The locked API moved."}],
        }}
        jobs = [
            {"name": "dependency-audit", "conclusion": "failure",
             "steps": [{"name": "Scan locked dependencies", "conclusion": "failure"}]},
            {"name": "compatibility", "conclusion": "failure",
             "steps": [{"name": "dependency API regression", "conclusion": "failure"}]},
        ]
        github = RepairGitHub(jobs)
        self.assertTrue(queue_repair(github, config, pr(1), BASE, run(pr(1), conclusion="failure"), print))
        self.assertEqual(github.writes[0][1]["inputs"]["paths"], "src/client.ts")

    def test_invalid_configuration_fails(self):
        with self.assertRaises(ValueError):
            policy({**CONFIG, "max_attempts": True})

    def test_pr_report_flag_must_be_boolean(self):
        self.assertTrue(policy({**CONFIG, "pr_report": True})["pr_report"])
        with self.assertRaises(ValueError):
            policy({**CONFIG, "pr_report": "yes"})

    def test_pr_report_posts_one_comment_per_managed_pr(self):
        class ReportGitHub(FakeGitHub):
            def pages(self, path, **query):
                if path == "issues/1/comments":
                    return iter([])
                return super().pages(path, **query)

        github = ReportGitHub([pr(1)])
        self.reconcile(github, config={**CONFIG, "pr_report": True})
        [write] = [w for w in github.writes if w[0] == "issues/1/comments"]
        self.assertIn(REPORT_MARKER, write[1]["body"])
        self.assertIn("PR #1", write[1]["body"])
        self.assertIn("CI requested for head", write[1]["body"])

    def test_pr_report_is_off_by_default(self):
        github = FakeGitHub([pr(1)])
        self.reconcile(github)
        self.assertFalse(any(path.startswith("issues/") for path, _ in github.writes))

    def test_pr_report_updates_the_existing_bot_comment_only_when_changed(self):
        class FrozenDatetime:
            @staticmethod
            def now(tz=None):
                return datetime(2026, 1, 22, 12, 0, tzinfo=tz)
            fromisoformat = staticmethod(datetime.fromisoformat)

        class ReportGitHub(FakeGitHub):
            comments = []

            def pages(self, path, **query):
                if path == "issues/1/comments":
                    return iter(self.comments)
                return super().pages(path, **query)

        with patch("scheduler.datetime", FrozenDatetime):
            github = ReportGitHub([pr(1)])
            self.reconcile(github, config={**CONFIG, "pr_report": True})
            [(path, payload)] = [w for w in github.writes if w[0].startswith("issues/")]
            self.assertEqual(path, "issues/1/comments")
            github.comments = [{"id": 7, "user": {"id": ACTIONS_BOT_ID}, "body": payload["body"]}]
            github.writes.clear()
            self.reconcile(github, config={**CONFIG, "pr_report": True})
            self.assertFalse(any(p.startswith("issues/") for p, _ in github.writes))
            github.comments[0]["body"] = f"{REPORT_MARKER}\nstale"
            self.reconcile(github, config={**CONFIG, "pr_report": True})
            [(path, payload)] = [w for w in github.writes if w[0].startswith("issues/")]
            self.assertEqual(path, "issues/comments/7")
            self.assertIn(REPORT_MARKER, payload["body"])


if __name__ == "__main__":
    unittest.main()


class RepairRetryTests(unittest.TestCase):
    def config(self, **overrides):
        return {**CONFIG, "repair": {
            "workflow": "repair.yml", "max_attempts": 2,
            "rules": [{"job": "compatibility", "step": "dependency API regression",
                       "paths": "src/client.ts", "diagnosis": "The locked API moved."}],
            **overrides,
        }}

    def github(self, repair_runs=()):
        class RetryGitHub(FakeGitHub):
            def __init__(self):
                super().__init__([])
                self.jobs = [{"name": "compatibility", "conclusion": "failure", "steps": [
                    {"name": "dependency API regression", "conclusion": "failure"}]}]
                self.repair_runs = repair_runs

            def pages(self, path, **query):
                if path.endswith("/jobs"):
                    return iter(self.jobs)
                if path == "actions/workflows/repair.yml/runs":
                    return (item for item in self.repair_runs
                            if query.get("status", item["status"]) == item["status"]
                            and query.get("head_sha", item["head_sha"]) == item["head_sha"])
                if path == "actions/workflows/checks.yml/runs" and query.get("event") == "push":
                    return iter([{"head_sha": BASE, "conclusion": "success"}])
                return iter([])

        return RetryGitHub()

    def repair_run(self, attempts=1, updated="2026-01-01T00:00:00Z"):
        head = "1" * 40
        return {"display_title": f"Autorepo repair #1 {head} {BASE}", "head_sha": BASE,
                "status": "completed", "conclusion": "failure", "run_attempt": attempts,
                "created_at": updated, "updated_at": updated}

    def test_repair_retries_after_a_failed_attempt_once_the_backoff_elapsed(self):
        # In-place repair: no proposal branch exists anymore, so a failed
        # attempt only waits out the backoff before the next dispatch.
        github = self.github([self.repair_run()])
        self.assertTrue(queue_repair(github, self.config(), pr(1), BASE,
                                     run(pr(1), conclusion="failure"), print))
        self.assertEqual(len(github.writes), 1)

    def test_repair_parks_while_a_repair_run_is_in_progress(self):
        running = self.repair_run()
        running["status"] = "in_progress"
        github = self.github([running])
        self.assertFalse(queue_repair(github, self.config(), pr(1), BASE,
                                      run(pr(1), conclusion="failure"), print))
        self.assertFalse(github.writes)

    def test_repair_budget_is_exhausted_after_max_attempts(self):
        messages = []
        github = self.github([self.repair_run(attempts=2)])
        self.assertFalse(queue_repair(github, self.config(), pr(1), BASE,
                                      run(pr(1), conclusion="failure"), messages.append))
        self.assertFalse(github.writes)
        self.assertIn("repair attempt budget exhausted", "\n".join(messages))

    def test_repair_waits_for_the_backoff_after_an_attempt(self):
        recent = datetime.now(timezone.utc).isoformat()
        github = self.github([self.repair_run(updated=recent)])
        self.assertFalse(queue_repair(github, self.config(), pr(1), BASE,
                                      run(pr(1), conclusion="failure"), print))
        self.assertFalse(github.writes)

    def test_repair_max_attempts_defaults_to_one(self):
        config = self.config()
        del config["repair"]["max_attempts"]
        github = self.github([self.repair_run()])
        self.assertFalse(queue_repair(github, config, pr(1), BASE,
                                      run(pr(1), conclusion="failure"), print))
        self.assertFalse(github.writes)

    def test_repair_rules_accept_a_single_line_verify_command(self):
        rule = {"job": "compatibility", "step": "dependency API regression",
                "paths": "src/client.ts", "diagnosis": "The locked API moved.",
                "verify": "pnpm -C packages/server test"}
        config = {**CONFIG, "repair": {"workflow": "repair.yml", "rules": [rule]}}
        self.assertTrue(policy(config))
        bad = {**rule, "verify": "a\nb"}
        with self.assertRaises(ValueError):
            policy({**CONFIG, "repair": {"workflow": "repair.yml", "rules": [bad]}})
        with self.assertRaises(ValueError):
            policy({**CONFIG, "repair": {"workflow": "repair.yml",
                                        "rules": [{**rule, "unknown": "x"}]}})

    def test_repair_dispatch_carries_the_merged_verify_commands(self):
        rule = {"job": "compatibility", "step": "dependency API regression",
                "paths": "src/client.ts", "diagnosis": "The locked API moved.",
                "verify": "pnpm test"}
        github = self.github([self.repair_run()])
        config = self.config(rules=[rule])
        self.assertTrue(queue_repair(github, config, pr(1), BASE,
                                     run(pr(1), conclusion="failure"), print))
        [(path, body)] = github.writes
        self.assertEqual(path, "actions/workflows/repair.yml/dispatches")
        self.assertEqual(body["inputs"]["verify"], "pnpm test")
        self.assertIn("paths", body["inputs"])

    def test_repair_max_attempts_is_validated(self):
        self.assertTrue(policy({**CONFIG, "repair": self.config()["repair"]}))
        config = self.config()
        config["repair"]["max_attempts"] = "2"
        with self.assertRaises(ValueError):
            policy({**CONFIG, "repair": config["repair"]})


class RepairRuleMergeTests(unittest.TestCase):
    def test_all_matching_rules_merge_into_one_dispatch(self):
        class MergeGitHub(FakeGitHub):
            def __init__(self, jobs):
                super().__init__([])
                self.jobs = jobs

            def pages(self, path, **query):
                if path.endswith("/jobs"):
                    return iter(self.jobs)
                if path == "actions/workflows/checks.yml/runs" and query.get("event") == "push":
                    return iter([{"head_sha": BASE, "conclusion": "success"}])
                return iter([])

        config = {**CONFIG, "repair": {
            "workflow": "repair.yml",
            "rules": [
                {"job": "dependency-audit", "step": "Scan locked dependencies",
                 "paths": "package.json pnpm-lock.yaml", "diagnosis": "Audit regression."},
                {"job": "compatibility", "step": "Run pnpm build",
                 "paths": "packages package.json pnpm-lock.yaml", "diagnosis": "Build regression."},
                {"job": "compatibility", "step": "Run pnpm test",
                 "paths": "packages", "diagnosis": "Test regression."},
            ],
        }}
        jobs = [
            {"name": "dependency-audit", "conclusion": "failure",
             "steps": [{"name": "Scan locked dependencies", "conclusion": "failure"}]},
            {"name": "compatibility", "conclusion": "failure",
             "steps": [{"name": "Run pnpm build", "conclusion": "failure"}]},
        ]
        github = MergeGitHub(jobs)
        self.assertTrue(queue_repair(github, config, pr(1), BASE,
                                    run(pr(1), conclusion="failure"), print))
        inputs = github.writes[0][1]["inputs"]
        self.assertEqual(inputs["paths"], "package.json pnpm-lock.yaml packages")
        self.assertEqual(inputs["diagnosis"], "1. Audit regression.\n2. Build regression.")


class AutoMergePolicyTests(unittest.TestCase):
    def config(self):
        return {**CONFIG, "merge": {"method": "squash", "required_checks": ["CI"],
                                    "lockfiles": ["go.sum"]}}

    def github(self, files, commits, repair_policy=None, patches=None, manifests=None):
        class MergeGitHub(FakeGitHub):
            def __init__(self):
                candidate = pr(1)
                candidate["base"]["sha"] = BASE
                super().__init__([candidate])

            def pages(self, path, **query):
                if path == "pulls/1/files":
                    return iter(files)
                if path == "pulls/1/commits":
                    return iter(commits)
                if path == "actions/workflows/checks.yml/runs" and query.get("event") == "push":
                    return iter([{"head_sha": BASE, "conclusion": "success"}])
                return iter([])

            def request(self, path, body=None, **kwargs):
                if path.startswith("compare/") and patches is not None:
                    return {"files": [{"filename": name, "patch": patch}
                                      for name, patch in patches.items()]}
                if manifests is not None and path.startswith("contents/"):
                    name, _, ref = path[len("contents/"):].partition("?ref=")
                    if name in manifests and ref in (BASE, "1" * 40):
                        side = 0 if ref == BASE else 1
                        content = base64.b64encode(json.dumps(manifests[name][side]).encode()).decode()
                        return {"content": content}
                if path.startswith("contents/.github/autorepo-repair.json"):
                    if repair_policy is None:
                        raise HTTPError("404", 404, "Not Found", None, None)
                    content = base64.b64encode(json.dumps(repair_policy).encode()).decode()
                    return {"content": content}
                if path == "pulls/1/merge":
                    self.writes.append((path, body))
                    return {"merged": True}
                return super().request(path, body, **kwargs)

        return MergeGitHub()

    class protection:
        def request(self, path):
            return {"required_status_checks": {"strict": True,
                                                "checks": [{"context": "CI", "app_id": 15368}]},
                    "enforce_admins": {"enabled": True},
                    "allow_force_pushes": {"enabled": False},
                    "allow_deletions": {"enabled": False}}

    def commit(self, author_id):
        return {"author": {"id": author_id}, "commit": {"verification": {"verified": True}}}

    def file(self, name):
        return {"filename": name, "status": "modified"}

    def merged_pr(self, group="production-patch-a1b2c3d4"):
        candidate = pr(1, group=group)
        candidate["base"]["sha"] = BASE
        return candidate

    def test_major_or_ungrouped_pr_merges_when_green(self):
        # Majors are not a supervised-only class anymore: rank None (ungrouped,
        # e.g. a semver-major branch) still auto-merges on green CI.
        github = self.github([self.file("go.sum")], [self.commit(BOT_ID)])
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, None)
        self.assertEqual(state, "merged")

    def test_merge_accepts_a_base_without_push_ci_when_it_is_on_the_protected_branch(self):
        # Controller merges use GITHUB_TOKEN and emit no push event, so the base
        # commit can lack a CI run; it is still green via branch protection.
        def file_(name):
            return {"filename": name, "status": "modified"}

        class NoPushCiGitHub(FakeGitHub):
            def __init__(self):
                candidate = pr(1)
                candidate["base"]["sha"] = BASE
                super().__init__([candidate])

            def pages(self, path, **query):
                if path == "pulls/1/files":
                    return iter([file_("go.sum")])
                if path == "pulls/1/commits":
                    return iter([{"author": {"id": BOT_ID}, "commit": {"verification": {"verified": True}}}])
                return iter([])

            def request(self, path, body=None, **kwargs):
                if path == "pulls/1/merge":
                    self.writes.append((path, body))
                    return {"merged": True}
                return super().request(path, body, **kwargs)

        github = NoPushCiGitHub()
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertEqual(state, "merged")

    def test_in_place_repair_merges_when_green_and_paths_are_allowed(self):
        policy = {"enabled": True, "blocked_paths": [".github/**", "**/*.test.*"]}
        github = self.github([self.file("go.sum"), self.file("src/client.ts")],
                             [self.commit(BOT_ID), self.commit(ACTIONS_BOT_ID)], repair_policy=policy)
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertEqual(state, "merged")

    def test_repair_touching_a_blocked_path_stays_supervised(self):
        policy = {"enabled": True, "blocked_paths": [".github/**"]}
        github = self.github([self.file("go.sum"), self.file(".github/workflows/ci.yml")],
                             [self.commit(BOT_ID), self.commit(ACTIONS_BOT_ID)], repair_policy=policy)
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("outside the approved surface", state)
        self.assertFalse(github.writes)

    def test_app_changes_without_the_apply_bot_commit_are_blocked(self):
        policy = {"enabled": True, "blocked_paths": [".github/**"]}
        github = self.github([self.file("go.sum"), self.file("src/client.ts")],
                             [self.commit(BOT_ID)], repair_policy=policy)
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("trusted apply-bot commit", state)
        self.assertFalse(github.writes)

    PIN_PATCH = ("@@ -113,7 +113,7 @@ jobs:\n"
                 "                   path: patch\n"
                 "-              uses: Blecoeur/autorepo/apply@d9c34a0e623cfe6abb2229900091de2dc8a8fe3d # v1\n"
                 "+              uses: Blecoeur/autorepo/apply@4949f25886eac31557c981ef288d72785371f04b # v1\n"
                 "               with:\n")

    def test_action_pin_bump_merges_when_green(self):
        github = self.github([self.file(".github/workflows/ci.yml")], [self.commit(BOT_ID)],
                             patches={".github/workflows/ci.yml": self.PIN_PATCH})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertEqual(state, "merged")

    def test_workflow_change_beyond_pins_stays_supervised(self):
        policy = {"enabled": True, "blocked_paths": [".github/**"]}
        patch = self.PIN_PATCH + "+              run: echo pwned\n"
        github = self.github([self.file(".github/workflows/ci.yml")], [self.commit(BOT_ID)],
                             repair_policy=policy, patches={".github/workflows/ci.yml": patch})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("outside the approved surface", state)
        self.assertFalse(github.writes)

    def test_pin_bump_with_an_apply_bot_commit_stays_supervised(self):
        policy = {"enabled": True, "blocked_paths": [".github/**"]}
        github = self.github([self.file(".github/workflows/ci.yml")],
                             [self.commit(BOT_ID), self.commit(ACTIONS_BOT_ID)],
                             repair_policy=policy, patches={".github/workflows/ci.yml": self.PIN_PATCH})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("outside the approved surface", state)
        self.assertFalse(github.writes)

    def test_pin_bump_with_a_non_workflow_extra_stays_supervised(self):
        github = self.github([self.file(".github/workflows/ci.yml"), self.file("src/client.ts")],
                             [self.commit(BOT_ID)],
                             patches={".github/workflows/ci.yml": self.PIN_PATCH})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("blocked", state)
        self.assertFalse(github.writes)

    def test_pin_bump_without_a_compare_patch_stays_supervised(self):
        policy = {"enabled": True, "blocked_paths": [".github/**"]}
        github = self.github([self.file(".github/workflows/ci.yml")], [self.commit(BOT_ID)],
                             repair_policy=policy, patches={})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("outside the approved surface", state)
        self.assertFalse(github.writes)

    DOCKER_PATCH = ("@@ -8,7 +8,7 @@\n"
                    " # ---------- build ----------\n"
                    "-FROM node@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build\n"
                    "+FROM node@sha256:92161bd46fb90ae229ff170d73c37f231bb152f52d2264b72b8ac5d00c760f21 AS build\n"
                    "@@ -29,7 +29,7 @@\n"
                    " # ---------- runtime ----------\n"
                    "-FROM node@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f\n"
                    "+FROM node@sha256:92161bd46fb90ae229ff170d73c37f231bb152f52d2264b72b8ac5d00c760f21\n")

    def test_docker_pin_bump_merges_when_green(self):
        github = self.github([self.file("Dockerfile")], [self.commit(BOT_ID)],
                             patches={"Dockerfile": self.DOCKER_PATCH})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertEqual(state, "merged")

    def test_docker_change_beyond_pins_stays_supervised(self):
        policy = {"enabled": True, "blocked_paths": [".github/**"]}
        patch = self.DOCKER_PATCH + "+RUN echo pwned\n"
        github = self.github([self.file("Dockerfile")], [self.commit(BOT_ID)],
                             repair_policy=policy, patches={"Dockerfile": patch})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("blocked", state)
        self.assertFalse(github.writes)

    MANIFEST_BEFORE = {"name": "server", "scripts": {"build": "tsc"},
                       "dependencies": {"axios": "^1.20.0"},
                       "devDependencies": {"typescript": "^5.0.0"}}
    MANIFEST_AFTER = {"name": "server", "scripts": {"build": "tsc"},
                      "dependencies": {"axios": "^1.22.0"},
                      "devDependencies": {"typescript": "^5.0.0"}}

    def test_manifest_bump_merges_when_green(self):
        github = self.github([self.file("packages/server/package.json"), self.file("go.sum")],
                             [self.commit(BOT_ID)],
                             manifests={"packages/server/package.json":
                                        (self.MANIFEST_BEFORE, self.MANIFEST_AFTER)})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertEqual(state, "merged")

    def test_manifest_change_beyond_dependencies_stays_supervised(self):
        after = {**self.MANIFEST_AFTER, "scripts": {"build": "tsc && echo pwned"}}
        github = self.github([self.file("packages/server/package.json"), self.file("go.sum")],
                             [self.commit(BOT_ID)],
                             manifests={"packages/server/package.json": (self.MANIFEST_BEFORE, after)})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("blocked", state)
        self.assertFalse(github.writes)

    def test_manifest_key_addition_stays_supervised(self):
        after = {**self.MANIFEST_AFTER, "dependencies": {"axios": "^1.22.0", "evil": "^1.0.0"}}
        github = self.github([self.file("packages/server/package.json"), self.file("go.sum")],
                             [self.commit(BOT_ID)],
                             manifests={"packages/server/package.json": (self.MANIFEST_BEFORE, after)})
        state = auto_merge(github, self.protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("blocked", state)
        self.assertFalse(github.writes)


class PinOnlyWorkflowDiffTests(unittest.TestCase):
    def test_accepts_a_real_dependabot_pin_patch(self):
        patch = ("@@ -60,7 +60,7 @@ steps:\n"
                 "-    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n"
                 "+    uses: actions/checkout@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v8\n")
        self.assertTrue(pin_only_workflow_diff(patch))

    def test_rejects_a_missing_patch(self):
        self.assertFalse(pin_only_workflow_diff(None))
        self.assertFalse(pin_only_workflow_diff(""))

    def test_rejects_a_context_only_patch(self):
        self.assertFalse(pin_only_workflow_diff("@@ -1,2 +1,2 @@\n context\n"))

    def test_rejects_any_non_pin_change(self):
        patch = ("@@ -60,7 +60,7 @@ steps:\n"
                 "-    uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n"
                 "+    uses: actions/checkout@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v8\n"
                 "+    run: echo pwned\n")
        self.assertFalse(pin_only_workflow_diff(patch))

    def test_rejects_a_pin_lookalike_without_a_ref(self):
        self.assertFalse(pin_only_workflow_diff("+    uses: ./local/action\n"))

    def test_accepts_a_yaml_list_item_pin_line(self):
        # Pins on `- uses:` list items (e.g. the validate action in test.yml)
        # produce diff lines with two dashes; both must be accepted.
        patch = ("@@ -35,7 +35,7 @@\n"
                 "-      - uses: Blecoeur/autorepo/validate@4949f25886eac31557c981ef288d72785371f04b # v1\n"
                 "+      - uses: Blecoeur/autorepo/validate@bfa4fc785ee5c0e91331a9363a56f25dd0cfc950 # v1\n")
        self.assertTrue(pin_only_workflow_diff(patch))


class DockerPinOnlyDiffTests(unittest.TestCase):
    def test_accepts_a_real_dependabot_digest_patch(self):
        patch = ("@@ -8,7 +8,7 @@\n"
                 "-FROM node@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build\n"
                 "+FROM node@sha256:92161bd46fb90ae229ff170d73c37f231bb152f52d2264b72b8ac5d00c760f21 AS build\n"
                 "@@ -29,7 +29,7 @@\n"
                 "-FROM node@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f\n"
                 "+FROM node@sha256:92161bd46fb90ae229ff170d73c37f231bb152f52d2264b72b8ac5d00c760f21\n")
        self.assertTrue(docker_pin_only_diff(patch))

    def test_accepts_a_tag_pin_bump(self):
        self.assertTrue(docker_pin_only_diff("-FROM node:24-alpine\n+FROM node:26-alpine\n"))

    def test_rejects_a_missing_patch(self):
        self.assertFalse(docker_pin_only_diff(None))
        self.assertFalse(docker_pin_only_diff(""))

    def test_rejects_any_non_from_line(self):
        patch = ("-FROM node@sha256:abc123\n"
                 "+FROM node@sha256:def456\n"
                 "+RUN echo pwned\n")
        self.assertFalse(docker_pin_only_diff(patch))

    def test_rejects_an_unpinned_image_reference(self):
        self.assertFalse(docker_pin_only_diff("-FROM node\n+FROM node\n"))


class ManifestDependencyBumpOnlyTests(unittest.TestCase):
    def test_accepts_a_version_bump_in_dependencies(self):
        before = {"dependencies": {"axios": "^1.20.0"}, "scripts": {"build": "tsc"}}
        after = {"dependencies": {"axios": "^1.22.0"}, "scripts": {"build": "tsc"}}
        self.assertTrue(manifest_dependency_bump_only(before, after))

    def test_accepts_dev_and_peer_dependency_bumps(self):
        before = {"devDependencies": {"typescript": "^5.0.0"},
                  "peerDependencies": {"react": "^18.0.0"}}
        after = {"devDependencies": {"typescript": "^5.4.0"},
                 "peerDependencies": {"react": "^18.3.0"}}
        self.assertTrue(manifest_dependency_bump_only(before, after))

    def test_accepts_a_pnpm_overrides_bump(self):
        before = {"pnpm": {"overrides": {"axios": "^1.20.0"}}, "name": "root"}
        after = {"pnpm": {"overrides": {"axios": "^1.22.0"}}, "name": "root"}
        self.assertTrue(manifest_dependency_bump_only(before, after))

    def test_rejects_a_scripts_change(self):
        before = {"scripts": {"build": "tsc"}, "dependencies": {"axios": "^1.20.0"}}
        after = {"scripts": {"build": "tsc && echo pwned"}, "dependencies": {"axios": "^1.22.0"}}
        self.assertFalse(manifest_dependency_bump_only(before, after))

    def test_rejects_a_dependency_addition(self):
        before = {"dependencies": {"axios": "^1.20.0"}}
        after = {"dependencies": {"axios": "^1.22.0", "evil": "^1.0.0"}}
        self.assertFalse(manifest_dependency_bump_only(before, after))

    def test_rejects_a_top_level_key_addition(self):
        before = {"name": "server", "dependencies": {"axios": "^1.20.0"}}
        after = {"name": "server", "dependencies": {"axios": "^1.22.0"}, "evil": True}
        self.assertFalse(manifest_dependency_bump_only(before, after))

    def test_rejects_a_type_change(self):
        before = {"dependencies": {"axios": "^1.20.0"}}
        after = {"dependencies": {"axios": {"version": "^1.22.0"}}}
        self.assertFalse(manifest_dependency_bump_only(before, after))


class UpdateTimeoutTests(unittest.TestCase):
    def reconcile(self, github, config=CONFIG):
        messages = []
        reconcile(github, config, (), messages.append)
        return "\n".join(messages)

    def stale_marker(self, state="pending"):
        return {"context": MARKER, "state": state, "description": BASE,
                "creator": {"id": ACTIONS_BOT_ID}, "updated_at": "2020-01-01T00:00:00Z"}

    @patch("scheduler.sleep")
    def test_timed_out_update_on_a_healthy_pr_is_retried_once(self, _sleep):
        marker = self.stale_marker()

        class StalledGitHub(FakeGitHub):
            def pages(self, path, **query):
                if path.endswith("/statuses"):
                    return iter([marker])
                return super().pages(path, **query)

        github = StalledGitHub([pr(1)], behind=("1",))
        report = self.reconcile(github)
        self.assertIn("retried the update on the healthy PR", report)
        self.assertIn("branch update not confirmed", report)
        self.assertEqual([p for p, _ in github.writes],
                         [f"statuses/{'1' * 40}", "pulls/1/update-branch"])

    @patch("scheduler.sleep")
    def test_timed_out_update_on_a_conflicted_pr_is_closed(self, _sleep):
        marker = self.stale_marker()

        class DirtyGitHub(FakeGitHub):
            def pages(self, path, **query):
                if path.endswith("/statuses"):
                    return iter([marker])
                return super().pages(path, **query)

            def request(self, path, body=None, **kwargs):
                if path == "pulls/1" and body is None:
                    return {**pr(1), "state": "open", "mergeable_state": "dirty"}
                return super().request(path, body, **kwargs)

        github = DirtyGitHub([pr(1)], behind=("1",))
        report = self.reconcile(github)
        self.assertIn("closed the PR so Dependabot can recreate it", report)
        [comment] = [body for path, body in github.writes if path == "issues/1/comments"]
        self.assertIn("did not complete within 60 minutes", comment["body"])
        self.assertIn(("pulls/1", {"state": "closed"}), github.writes)
        self.assertNotIn("pulls/1/update-branch", [p for p, _ in github.writes])

    @patch("scheduler.sleep")
    def test_second_consecutive_timeout_closes_a_healthy_pr(self, _sleep):
        markers = [self.stale_marker(), self.stale_marker()]

        class StalledGitHub(FakeGitHub):
            def pages(self, path, **query):
                if path.endswith("/statuses"):
                    return iter(markers)
                return super().pages(path, **query)

        github = StalledGitHub([pr(1)], behind=("1",))
        report = self.reconcile(github)
        self.assertIn("closed the PR so Dependabot can recreate it", report)
        self.assertIn(("pulls/1", {"state": "closed"}), github.writes)
        self.assertNotIn("pulls/1/update-branch", [p for p, _ in github.writes])

    @patch("scheduler.sleep")
    def test_timed_out_update_with_a_moved_head_is_left_alone(self, _sleep):
        marker = self.stale_marker()

        class MovedGitHub(FakeGitHub):
            def pages(self, path, **query):
                if path.endswith("/statuses"):
                    return iter([marker])
                return super().pages(path, **query)

            def request(self, path, body=None, **kwargs):
                if path == "pulls/1" and body is None:
                    return {**pr(1), "state": "open",
                            "head": {**pr(1)["head"], "sha": "a" * 40}}
                return super().request(path, body, **kwargs)

        github = MovedGitHub([pr(1)], behind=("1",))
        report = self.reconcile(github)
        self.assertIn("PR state changed", report)
        self.assertFalse(github.writes)


class ApproveActionRequiredTests(unittest.TestCase):
    def approve(self, runs, pulls=(pr(1),)):
        from scheduler import approve_action_required
        posted = []

        class Fake:
            repository = REPO

            def pages(self, path, **query):
                if path == "pulls":
                    assert query.get("state") == "open"
                    return iter(pulls)
                assert path == "actions/runs"
                assert query.get("event") == "pull_request"
                return iter(runs)

            def request(self, path, body=None, **kwargs):
                assert kwargs.get("method") == "POST"
                posted.append(path)
                return None

        lines = []
        approved = approve_action_required(Fake(), lines.append, "trunk")
        return approved, posted, lines

    def run_on_managed_head(self, run_id, conclusion="action_required", **overrides):
        candidate = pr(1)
        return {"id": run_id, "event": "pull_request", "conclusion": conclusion,
                "head_branch": candidate["head"]["ref"], "head_sha": candidate["head"]["sha"],
                "head_repository": {"full_name": REPO}, **overrides}

    def test_action_required_run_on_a_managed_pr_head_is_approved(self):
        approved, posted, lines = self.approve([
            self.run_on_managed_head(1),
            self.run_on_managed_head(2, conclusion="success"),
            self.run_on_managed_head(3, conclusion=None, status="in_progress"),
        ])
        self.assertEqual(approved, [1])
        self.assertEqual(posted, ["actions/runs/1/approve"])
        self.assertEqual(lines, ["Approved workflow run 1 that was waiting at action_required."])

    def test_fork_pull_request_runs_are_left_for_human_approval(self):
        approved, posted, _ = self.approve([
            self.run_on_managed_head(1, head_repository={"full_name": "intruder/fork"}),
        ])
        self.assertEqual(approved, [])
        self.assertEqual(posted, [])

    def test_runs_on_unmanaged_branches_or_stale_heads_are_not_approved(self):
        approved, posted, _ = self.approve([
            self.run_on_managed_head(1, head_branch="dependabot/gomod/other-group-a1b2c3d"),
            self.run_on_managed_head(2, head_sha="f" * 40),
            self.run_on_managed_head(3, head_branch="feature/work"),
        ])
        self.assertEqual(approved, [])
        self.assertEqual(posted, [])

    def test_runs_on_closed_or_untrusted_prs_are_not_approved(self):
        approved, posted, _ = self.approve(
            [self.run_on_managed_head(1)],
            pulls=[pr(1, user=42)],
        )
        self.assertEqual(approved, [])
        self.assertEqual(posted, [])

    def test_nothing_to_approve_is_a_no_op(self):
        approved, posted, _ = self.approve([
            {"id": 9, "event": "pull_request", "conclusion": "failure"},
        ])
        self.assertEqual(approved, [])
        self.assertEqual(posted, [])


class RepairAdvisoriesDispatchTests(unittest.TestCase):
    def test_repair_dispatch_carries_sanitized_advisories(self):
        from scheduler import queue_repair
        config = {
            "branch": "trunk", "validation_workflow": "checks.yml",
            "version_groups": {"production-patch": 4}, "retry_minutes": 15,
            "max_attempts": 2, "update_timeout_minutes": 60, "pause_for_critical": False,
            "repair": {"workflow": "repair.yml", "max_attempts": 2, "rules": [{
                "job": "dependency-audit", "step": "Scan locked dependencies",
                "paths": "package.json", "diagnosis": "audit failure", "verify": "pnpm audit",
            }]},
        }
        dispatches = []

        class Fake:
            repository = REPO

            def pages(self, path, **query):
                if path == "pulls":
                    return iter([pr(1)])
                if path == f"actions/runs/{500}/jobs":
                    return iter([{"name": "dependency-audit", "conclusion": "failure",
                                  "steps": [{"name": "Scan locked dependencies", "conclusion": "failure"}]}])
                if path.endswith("/runs"):
                    return iter([run(pr(1), conclusion="success")])
                return iter([])

            def request(self, path, body=None, **kwargs):
                if path == "branches/trunk":
                    return {"commit": {"sha": BASE}}
                if path.endswith("/dispatches"):
                    dispatches.append(body)
                    return None
                raise AssertionError(path)

        candidate = pr(1)
        candidate["head"]["sha"] = "c" * 40
        validation = run(candidate, conclusion="failure")
        validation["id"] = 500
        targets = ["GHSA-bbbb-cccc-dddd", "GHSA-aaaa-bbbb-cccc"]
        self.assertTrue(queue_repair(Fake(), config, candidate, BASE, validation, print, targets))
        self.assertEqual(dispatches[0]["inputs"]["advisories"], "GHSA-aaaa-bbbb-cccc,GHSA-bbbb-cccc-dddd")

    def test_repair_dispatch_rejects_malformed_advisories(self):
        from scheduler import queue_repair
        config = {
            "branch": "trunk", "validation_workflow": "checks.yml",
            "version_groups": {"production-patch": 4}, "retry_minutes": 15,
            "max_attempts": 2, "update_timeout_minutes": 60, "pause_for_critical": False,
            "repair": {"workflow": "repair.yml", "max_attempts": 2, "rules": [{
                "job": "dependency-audit", "step": "Scan locked dependencies",
                "paths": "package.json", "diagnosis": "audit failure",
            }]},
        }

        class Fake:
            repository = REPO

            def pages(self, path, **query):
                if path == "pulls":
                    return iter([pr(1)])
                if path == "actions/runs/500/jobs":
                    return iter([{"name": "dependency-audit", "conclusion": "failure",
                                  "steps": [{"name": "Scan locked dependencies", "conclusion": "failure"}]}])
                if path.endswith("/runs"):
                    return iter([run(pr(1), conclusion="success")])
                return iter([])

            def request(self, path, body=None, **kwargs):
                if path == "branches/trunk":
                    return {"commit": {"sha": BASE}}
                raise AssertionError(path)

        candidate = pr(1)
        candidate["head"]["sha"] = "c" * 40
        validation = run(candidate, conclusion="failure")
        validation["id"] = 500
        with self.assertRaisesRegex(ValueError, "advisory"):
            queue_repair(Fake(), config, candidate, BASE, validation, print, ["GHSA-bad; rm -rf /"])


class AutoMergeProtectionFallbackTests(unittest.TestCase):
    def config(self):
        return {**CONFIG, "merge": {"method": "squash", "required_checks": ["CI"],
                                    "lockfiles": ["go.sum"]}}

    def github(self, check_runs):
        class MergeGitHub(FakeGitHub):
            def __init__(self):
                candidate = pr(1)
                candidate["base"]["sha"] = BASE
                super().__init__([candidate])

            def pages(self, path, **query):
                if path == "pulls/1/files":
                    return iter([{"filename": "go.sum", "status": "modified"}])
                if path == "pulls/1/commits":
                    return iter([{"author": {"id": BOT_ID},
                                  "commit": {"verification": {"verified": True}}}])
                if path == "actions/workflows/checks.yml/runs" and query.get("event") == "push":
                    return iter([{"head_sha": BASE, "conclusion": "success"}])
                if path.startswith("commits/") and path.endswith("/check-runs"):
                    return iter(check_runs)
                return iter([])

            def request(self, path, body=None, **kwargs):
                if path == "pulls/1/merge":
                    self.writes.append((path, body))
                    return {"merged": True}
                return super().request(path, body, **kwargs)

        return MergeGitHub()

    class no_protection:
        def request(self, path):
            raise HTTPError("404", 404, "Not Found", None, None)

    def merged_pr(self):
        candidate = pr(1)
        candidate["base"]["sha"] = BASE
        return candidate

    def test_fallback_merges_when_required_checks_are_green(self):
        github = self.github([{"name": "CI", "status": "completed", "conclusion": "success"}])
        state = auto_merge(github, self.no_protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertEqual(state, "merged")
        self.assertEqual(github.writes[0][0], "pulls/1/merge")

    def test_fallback_blocks_when_a_required_check_is_not_green(self):
        github = self.github([{"name": "CI", "status": "completed", "conclusion": "failure"}])
        state = auto_merge(github, self.no_protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("required checks are not green", state)
        self.assertFalse(github.writes)

    def test_fallback_blocks_when_a_required_check_is_missing(self):
        github = self.github([{"name": "Other", "status": "completed", "conclusion": "success"}])
        state = auto_merge(github, self.no_protection(), self.config(), self.merged_pr(), BASE, 4)
        self.assertIn("required checks are not green", state)
        self.assertFalse(github.writes)


class TrustedCommitTests(unittest.TestCase):
    def test_apply_bot_commit_needs_no_signature(self):
        from scheduler import trusted_commit
        commit = {"author": {"id": ACTIONS_BOT_ID},
                  "commit": {"verification": {"verified": False}}}
        self.assertTrue(trusted_commit(commit))

    def test_dependabot_commit_must_be_verified(self):
        from scheduler import trusted_commit
        self.assertTrue(trusted_commit({"author": {"id": BOT_ID},
                                        "commit": {"verification": {"verified": True}}}))
        self.assertFalse(trusted_commit({"author": {"id": BOT_ID},
                                         "commit": {"verification": {"verified": False}}}))

    def test_unknown_author_is_rejected(self):
        from scheduler import trusted_commit
        self.assertFalse(trusted_commit({"author": {"id": 1},
                                         "commit": {"verification": {"verified": True}}}))
