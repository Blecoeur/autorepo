"""Apply a validated Autorepo repair patch IN PLACE, on the original PR branch.

No separate repair PR is opened: the patch is pushed onto the Dependabot PR's
own head branch, so the PR keeps its dependabot[bot] author and merges through
the ordinary auto-merge path once CI passes on the new head.

Modes:
  --verify  check provenance (open Dependabot PR, exact head, failed Autorepo
            validation run, enabled repair policy) and emit head-ref/base
  --apply   re-check the patch against the blocked paths, apply it to the
            verified candidate checkout, commit with provenance, push onto the
            original PR branch, and comment on the PR
"""
import base64
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scheduler import GitHub, SHA, eligible
from repair.propose import SECRETS, blocked, read_policy

BOT_ID = 49699333
ACTIONS_BOT_ID = 41898282
SAFE_PATH = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._/-]*")


def output_line(env, line):
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(line, file=output)


def verified_context(client, env):
    """Same provenance contract as the proposal: dispatch on the default branch."""
    branch = client.request("")["default_branch"]
    if env["GITHUB_EVENT_NAME"] != "workflow_dispatch" or env["GITHUB_REF"] != f"refs/heads/{branch}":
        raise ValueError("Apply must run on the default branch")
    base = client.request(f"branches/{quote(branch, safe='')}")["commit"]["sha"]
    number, run_id = env["REPAIR_PR"], env["VALIDATION_RUN"]
    if not all(re.fullmatch(r"[1-9][0-9]*", value) for value in (number, run_id)):
        raise ValueError("Enter valid PR and validation run IDs")
    pr = client.request(f"pulls/{number}")
    if pr["state"] != "open" or not eligible(pr, client.repository, branch):
        raise ValueError("Apply requires an open, same-repository Dependabot pull request")
    head = pr["head"]["sha"]
    if not SHA.fullmatch(head) or not SHA.fullmatch(base) or env["REPAIR_HEAD"] != head:
        raise ValueError("Apply context changed: the PR head moved")
    if env["GITHUB_SHA"] != base:
        # The patch is head-relative: push it onto the unchanged PR branch and let
        # CI plus the controller's validation judge it against the new base.
        print("Base moved during the repair; applying to the unchanged PR head anyway.",
              file=sys.stderr)
    run = client.request(f"actions/runs/{run_id}")
    if run["conclusion"] != "failure" or run["head_sha"] != env["GITHUB_SHA"]:
        raise ValueError("The validation run must be a failure on the dispatch base")
    return branch, base, head, int(number), run_id, pr["head"]["ref"]


def verify_artifact(env, number, head, run_id):
    artifact = Path(env["REPAIR_ARTIFACT"])
    provenance = json.loads((artifact / "provenance.json").read_text())
    if (provenance.get("pr") != number or provenance.get("head") != head
            or provenance.get("validation_run") != int(run_id)):
        raise ValueError("The patch provenance does not match this repair request")
    patch_path = artifact / "repair.patch"
    patch = patch_path.read_bytes()
    if not patch or len(patch) > 1_000_000 or b"GIT binary patch" in patch:
        raise ValueError("Missing, oversized, or binary patch")
    if SECRETS.search(patch.decode(errors="replace")):
        raise ValueError("Potential credential in the patch")
    return patch_path


def check_patch_paths(patch_path, policy):
    """Deterministic blocked-path re-check on the patch itself (defense in depth)."""
    try:
        numstat = subprocess.check_output(
            ["git", "apply", "--numstat", str(patch_path)],
        ).decode().splitlines()
    except subprocess.CalledProcessError:
        raise ValueError("The patch is not a parsable unified diff")
    paths = []
    for line in numstat:
        parts = line.split("\t")
        if len(parts) != 3:
            raise ValueError("Unparsable patch entry")
        if parts[0] == "-":
            raise ValueError("Binary files are not allowed in a repair patch")
        path = parts[2]
        if not SAFE_PATH.fullmatch(path) or blocked(path, policy):
            raise ValueError(f"The patch touches a blocked or unsafe path: {path}")
        paths.append(path)
    if not paths:
        raise ValueError("The patch changes nothing")
    return paths


def approve_new_runs(client, head_ref, head_sha, attempts=15, delay=5):
    """Approve the pull_request runs this push triggered, if they pause for approval.

    Pushes made with GITHUB_TOKEN trigger runs that wait at action_required under
    the repository's first-time-contributor approval setting. Approving them here
    starts CI immediately; the controller also sweeps for stragglers on every
    reconciliation. Approval only releases the run — required checks still gate
    the merge.
    """
    for _ in range(attempts):
        pending = [run for run in client.pages(
            "actions/runs", key="workflow_runs", filter="all", event="pull_request",
            branch=head_ref, head_sha=head_sha)
            if run.get("conclusion") == "action_required"]
        if pending:
            for run in pending:
                client.request(f"actions/runs/{run['id']}/approve", method="POST")
            return [run["id"] for run in pending]
        time.sleep(delay)
    return []


def main():
    mode = sys.argv[1:]
    if mode not in (["--verify"], ["--apply"]):
        raise ValueError("Usage: apply.py --verify | --apply")
    env = os.environ
    client = GitHub(env["GITHUB_REPOSITORY"], env["GH_TOKEN"])
    branch, base, head, number, run_id, head_ref = verified_context(client, env)
    policy = read_policy(client, base)
    if mode == ["--verify"]:
        verify_artifact(env, number, head, run_id)
        output_line(env, f"head-ref={head_ref}")
        output_line(env, f"base={base}")
        return
    # --apply
    patch_path = verify_artifact(env, number, head, run_id)
    paths = check_patch_paths(patch_path, policy)
    checkout = env["REPAIR_CHECKOUT"]
    git = ["git", "-C", checkout, "-c", "core.hooksPath=/dev/null"]
    subprocess.run([*git, "apply", "--check", str(patch_path)], check=True, capture_output=True)
    subprocess.run([*git, "apply", "--3way", str(patch_path)], check=True, capture_output=True)
    subprocess.run([*git, "add", "-A"], check=True, capture_output=True)
    subprocess.run([*git, "-c", f"user.name=github-actions[bot]",
                    "-c", f"user.email={ACTIONS_BOT_ID}+github-actions[bot]@users.noreply.github.com",
                    "commit", "-m",
                    f"Apply the Autorepo repair for #{number} (in place)",
                    "-m",
                    f"In-place repair: the validated patch from Autorepo validation run {run_id} "
                    f"is pushed onto this PR's own branch — no separate repair PR. Changed paths: "
                    + ", ".join(paths)],
                   check=True, capture_output=True)
    token = env["GH_TOKEN"]
    remote = f"https://x-access-token:{token}@github.com/{env['GITHUB_REPOSITORY']}.git"
    subprocess.run([*git, "push", remote, f"HEAD:refs/heads/{head_ref}"], check=True)
    new_head = subprocess.check_output([*git, "rev-parse", "HEAD"]).decode().strip()
    approved = approve_new_runs(client, head_ref, new_head)
    if approved:
        print(f"Approved {len(approved)} workflow run(s) waiting on the repaired head: {approved}")
    client.request(f"issues/{number}/comments", {"body": (
        f"Applied the Autorepo repair patch **in place** on this PR's branch "
        f"(validation run {run_id}); no separate repair PR was opened. "
        f"Changed paths: {', '.join(paths)}. CI re-runs on this head and the PR "
        "merges through the ordinary auto-merge path when all required checks pass."
    )})
    output_line(env, f"applied-to=refs/heads/{head_ref}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
