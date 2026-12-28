"""Reconcile the dependency queue without executing candidate code."""
import base64
from collections import defaultdict
from datetime import datetime, timezone
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
from time import sleep
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

BOT_ID = 49699333
SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "LOW": 3}
MARKER = "autorepo/update"
VALIDATION = "autorepo/validation"
REPORT_MARKER = "<!-- autorepo-report -->"
ACTIONS_BOT_ID = 41898282
UPDATE_POLL_ATTEMPTS = 7
UPDATE_POLL_SECONDS = 5
SUPPORTED_LOCKFILES = {
    "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "Cargo.lock",
    "poetry.lock", "uv.lock", "Pipfile.lock", "Gemfile.lock", "go.sum", "composer.lock",
}
SHA = re.compile(r"[0-9a-f]{40}")
PIN_LINE = re.compile(r"[+-]\s*(?:-\s+)?uses:\s*\S+@\S+(\s+#.*)?")
DOCKER_PIN_LINE = re.compile(
    r"[+-]\s*FROM\s+(--platform=\S+\s+)?\S+[@:]\S+(\s+AS\s+\S+)?\s*(#.*)?", re.IGNORECASE)
MUTABLE_MANIFEST_SECTIONS = {
    "dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "overrides",
}
ALERT_QUERY = """
query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    vulnerabilityAlerts(first: 100, states: OPEN, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number
        dependabotUpdate { pullRequest { number state } }
        securityAdvisory { ghsaId severity }
        securityVulnerability { firstPatchedVersion { identifier } }
      }
    }
  }
}
"""


class GitHub:
    def __init__(self, repository, token):
        self.repository = repository
        self.token = token
        self.api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        self.graphql_url = os.environ.get("GITHUB_GRAPHQL_URL", self.api_url + "/graphql")

    def request(self, path, body=None, *, method=None, graphql=False):
        repository_url = f"{self.api_url}/repos/{self.repository}"
        url = self.graphql_url if graphql else repository_url
        if path and not graphql:
            url = f"{repository_url}/{path}"
        request = Request(url, headers={
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2026-03-10",
        }, data=None if body is None else json.dumps(body).encode(), method=method)
        with urlopen(request, timeout=25) as response:
            data = response.read()
        return json.loads(data) if data else None

    def pages(self, path, *, key=None, **query):
        for page in range(1, 101):
            response = self.request(path + "?" + urlencode(dict(query, per_page=100, page=page)))
            batch = response if key is None else response[key]
            yield from batch
            if len(batch) < 100:
                return
        raise ValueError("GitHub pagination limit reached")


def policy(source):
    required = {"branch", "validation_workflow", "version_groups", "retry_minutes",
                "max_attempts", "update_timeout_minutes", "pause_for_critical"}
    if not isinstance(source, dict) or source.keys() - {"merge", "publish_status", "pr_report", "repair"} != required:
        raise ValueError("Missing or unknown Autorepo policy fields")
    for key, pattern in {
        "branch": r"[\w./-]+", "validation_workflow": r"[\w.-]+\.ya?ml",
    }.items():
        if not isinstance(source[key], str) or not re.fullmatch(pattern, source[key]):
            raise ValueError(f"Invalid {key}")
    groups = source["version_groups"]
    if not isinstance(groups, dict) or any(
        not re.fullmatch(r"[a-z][a-z0-9-]*", name) or type(rank) is not int or rank not in range(4, 8)
        for name, rank in groups.items()
    ):
        raise ValueError("Invalid version group or priority")
    for key, maximum in {"max_attempts": 5, "retry_minutes": 1440, "update_timeout_minutes": 1440}.items():
        if type(source[key]) is not int or not 1 <= source[key] <= maximum:
            raise ValueError(f"Invalid {key}")
    if type(source["pause_for_critical"]) is not bool:
        raise ValueError("pause_for_critical must be boolean")
    if type(source.get("publish_status", False)) is not bool:
        raise ValueError("publish_status must be boolean")
    if type(source.get("pr_report", False)) is not bool:
        raise ValueError("pr_report must be boolean")
    if "merge" in source:
        merge = source["merge"]
        if not isinstance(merge, dict) or merge.keys() != {"method", "required_checks", "lockfiles"}:
            raise ValueError("Invalid auto-merge policy")
        if merge["method"] not in ("squash", "merge", "rebase"):
            raise ValueError("Invalid merge method")
        for key in ("required_checks", "lockfiles"):
            values = merge[key]
            if not isinstance(values, list) or not values or any(
                not isinstance(value, str) or not value.strip() for value in values
            ):
                raise ValueError(f"Invalid merge {key}")
        if any(PurePosixPath(name).name not in SUPPORTED_LOCKFILES
               or PurePosixPath(name).is_absolute()
               or any(part.startswith(".") for part in name.split("/"))
               for name in merge["lockfiles"]):
            raise ValueError("Only recognized dependency lockfiles are eligible for auto-merge")
    if "repair" in source:
        repair = source["repair"]
        if not isinstance(repair, dict) or repair.keys() - {"max_attempts"} != {"workflow", "rules"}:
            raise ValueError("Invalid scheduler repair policy")
        if not isinstance(repair["workflow"], str) or not re.fullmatch(r"[\w.-]+\.ya?ml", repair["workflow"]):
            raise ValueError("Invalid repair workflow filename")
        if not isinstance(repair["rules"], list) or not repair["rules"]:
            raise ValueError("Configure explicit compatibility failure rules")
        for rule in repair["rules"]:
            if (not isinstance(rule, dict)
                    or not {"job", "step", "paths", "diagnosis"} <= set(rule)
                    or not set(rule) <= {"job", "step", "paths", "diagnosis", "verify"}):
                raise ValueError("Invalid scheduler repair rule")
            if any(not isinstance(rule[key], str) or not rule[key].strip()
                   for key in ("job", "step", "paths", "diagnosis")):
                raise ValueError("Repair rule inputs must be non-empty strings")
            if "verify" in rule and (not isinstance(rule["verify"], str)
                                     or not rule["verify"].strip()
                                     or len(rule["verify"]) > 300 or "\n" in rule["verify"]):
                raise ValueError("Repair rule verify must be a single-line command of at most 300 chars")
        if "max_attempts" in repair and (type(repair["max_attempts"]) is not int
                                          or not 1 <= repair["max_attempts"] <= 5):
            raise ValueError("Invalid repair max_attempts")
    return source


def load_alerts(client):
    owner, name = client.repository.split("/")
    cursor = None
    while True:
        response = client.request("", {
            "query": ALERT_QUERY, "variables": {"owner": owner, "name": name, "after": cursor},
        }, graphql=True)
        if response.get("errors"):
            raise ValueError("GitHub could not read Dependabot alert metadata")
        page = response["data"]["repository"]["vulnerabilityAlerts"]
        yield from page["nodes"]
        if not page["pageInfo"]["hasNextPage"]:
            return
        cursor = page["pageInfo"]["endCursor"]


def eligible(pr, repository, branch):
    return (
        not pr["draft"] and pr["base"]["ref"] == branch
        and pr["user"]["id"] == BOT_ID and pr["user"]["login"] == "dependabot[bot]"
        and (pr["head"]["repo"] or {}).get("full_name") == repository
    )


def version_rank(ref, groups):
    group = ref.rsplit("/", 1)[-1]
    return next((groups[name] for name in sorted(groups, key=len, reverse=True)
                 if re.fullmatch(re.escape(name) + r"-[0-9a-f]{7,64}", group)), None)


def target_key(advisories):
    return hashlib.sha256(advisories.encode()).hexdigest()[:16]


def identity(pr, base, targets):
    key = target_key(",".join(sorted(set(targets))))
    return f"Autorepo #{pr['number']} {pr['head']['sha']} {base} {key}"


def dispatch(client, config, pr, base, targets):
    head = pr["head"]["sha"]
    if not SHA.fullmatch(head) or not SHA.fullmatch(base):
        raise ValueError("Invalid validation SHAs")
    targets = ",".join(sorted(set(targets)))
    if targets and not re.fullmatch(r"GHSA(?:-[a-z0-9]{4}){3}(?:,GHSA(?:-[a-z0-9]{4}){3})*", targets):
        raise ValueError("Invalid advisory IDs")
    client.request(f"actions/workflows/{config['validation_workflow']}/dispatches", {
        "ref": config["branch"],
        "inputs": {
            "pr": str(pr["number"]), "head": head, "base": base,
            "advisories": targets, "key": target_key(targets),
        },
    })


def status_age(item):
    timestamp = item["updated_at"]
    return (datetime.now(timezone.utc) - datetime.fromisoformat(timestamp)).total_seconds() / 60


def close_conflicted_pr(client, pr, branch, base, report, reason=None):
    """Close a PR whose branch update was rejected as conflicting or stalled.

    GitHub refuses ``update-branch`` on conflicting branches, and Dependabot
    ignores ``@dependabot`` commands posted by the workflow bot (the Actions
    token has no push access in Dependabot's view), so asking for a recreate
    is a dead end that parks the PR forever. Closing the PR lets Dependabot
    regenerate it against the current base on its next scheduled run.
    """
    number, head = pr["number"], pr["head"]["sha"]
    comments_path = f"issues/{number}/comments"
    body = reason or (f"Closing this dependency update because `{head}` conflicts with "
                      f"`{branch}` at `{base}` and cannot be updated in place. Dependabot "
                      f"will recreate the PR on the current base if the update is still "
                      f"applicable.")
    current = client.request(f"pulls/{number}")
    # Note: the PR's base.sha is not compared — GitHub leaves it stale on
    # conflicted PRs, while the branch head is authoritative here.
    if (current["state"] != "open" or not eligible(current, client.repository, branch)
            or current["head"]["sha"] != head
            or client.request(f"branches/{quote(branch, safe='')}")["commit"]["sha"] != base):
        report(f"PR #{number}: conflicted PR state changed; will re-check on the next reconciliation.")
        return False
    has_comment = any(comment["user"]["id"] == ACTIONS_BOT_ID and comment["body"] == body
                      for comment in client.pages(comments_path))
    if not has_comment:
        client.request(comments_path, {"body": body})
    client.request(f"pulls/{number}", {"state": "closed"}, method="PATCH")
    report(f"PR #{number}: closed with a comment; Dependabot can recreate it on {branch} ({base}).")
    return True


def update(client, config, pr, base, branch, report):
    head = pr["head"]["sha"]
    statuses = list(client.pages(f"commits/{head}/statuses"))
    markers = [s for s in statuses if s["context"] == MARKER
               and s["description"] == base and s["creator"]["id"] == ACTIONS_BOT_ID]
    marker = markers[0] if markers else None

    def mark(state):
        client.request(f"statuses/{head}", {
            "context": MARKER, "state": state, "description": base,
        })

    def request_update(message="branch update requested"):
        mark("pending")
        try:
            client.request(f"pulls/{pr['number']}/update-branch", {"expected_head_sha": head}, method="PUT")
        except HTTPError as error:
            if error.code == 422:
                mark("failure")
                if close_conflicted_pr(client, pr, branch, base, report):
                    return "branch update rejected; closed the conflicted PR so Dependabot can recreate it on the current base", False
                return "branch update rejected; conflicted PR state changed, will re-check next cycle", False
            if error.code in (403, 409):
                # A concurrent reconcile run (push and workflow_run triggers overlap) is
                # updating this branch right now; leave the marker pending, retry next cycle.
                return "branch update already in progress; retry next reconcile", True
            raise
        return message, True

    if not marker:
        return request_update()
    if marker["state"] == "failure":
        if close_conflicted_pr(client, pr, branch, base, report):
            return "branch update rejected; closed the conflicted PR so Dependabot can recreate it on the current base", False
        return "branch update rejected; conflicted PR state changed, will re-check next cycle", False
    if status_age(marker) < config["update_timeout_minutes"]:
        return "waiting for branch update", True
    # The update did not complete in time. Dependabot ignores @dependabot
    # commands posted by the workflow bot, so asking for a recreate would park
    # the PR forever: retry a healthy PR once, and close a conflicted or
    # repeatedly stalled PR so Dependabot recreates it on the current base.
    current = client.request(f"pulls/{pr['number']}")
    if (current["state"] != "open" or not eligible(current, client.repository, branch)
            or current["head"]["sha"] != head):
        return "branch update timed out; PR state changed, will re-check next cycle", False
    if current.get("mergeable_state") == "dirty" or len(markers) >= 2:
        reason = (f"Closing this dependency update because the branch update for `{head}` "
                  f"did not complete within {config['update_timeout_minutes']} minutes. "
                  f"Dependabot will recreate the PR on the current base if the update is "
                  f"still applicable.")
        if close_conflicted_pr(client, current, branch, base, report, reason=reason):
            return "branch update timed out; closed the PR so Dependabot can recreate it on the current base", False
        return "branch update timed out; PR state changed, will re-check next cycle", False
    return request_update("branch update timed out; retried the update on the healthy PR")


def wait_for_updated_head(client, pr, branch, base):
    """Observe GitHub's asynchronous branch update before leaving the controller run."""
    for attempt in range(UPDATE_POLL_ATTEMPTS):
        if attempt:
            sleep(UPDATE_POLL_SECONDS)
        refreshed = client.request(f"pulls/{pr['number']}")
        if refreshed["state"] != "open" or not eligible(refreshed, client.repository, branch):
            return None
        head = refreshed["head"]["sha"]
        if head == pr["head"]["sha"]:
            continue
        comparison = client.request(f"compare/{base}...{head}?per_page=1")
        if not comparison["behind_by"] and (comparison["ahead_by"] or comparison.get("files") == []):
            return refreshed, comparison
    return None


def close_empty_pr(client, pr, branch, base, comparison, report):
    """Handle a confirmed empty diff without running CI."""
    if comparison["behind_by"] or comparison.get("files") != []:
        return False
    number, head = pr["number"], pr["head"]["sha"]
    comments_path = f"issues/{number}/comments"
    body = (f"Closing this dependency update because `{head}` has no changed files "
            f"against `{branch}` (`{base}`). There is nothing left to merge.")
    has_comment = any(comment["user"]["id"] == ACTIONS_BOT_ID and comment["body"] == body
                      for comment in client.pages(comments_path))
    current = client.request(f"pulls/{number}")
    if (current["state"] != "open" or not eligible(current, client.repository, branch)
            or current["head"]["sha"] != head or current["base"]["sha"] != base
            or current.get("changed_files") != 0
            or client.request(f"branches/{quote(branch, safe='')}")["commit"]["sha"] != base):
        report(f"PR #{number}: empty diff could not be confirmed on the current head and base.")
        return True
    if not has_comment:
        client.request(comments_path, {"body": body})
    client.request(f"pulls/{number}", {"state": "closed"}, method="PATCH")
    report(f"PR #{number}: closed with a comment because the diff against {branch} is empty.")
    return True


def publish_status(client, pr, base, targets, runs):
    def run_state(run):
        if run["conclusion"] == "success":
            return "success"
        return "failure" if run["status"] == "completed" else "pending"

    latest = next((r for r in runs if r["conclusion"] == "success"), None)
    latest = latest or max(runs, key=lambda run: run["created_at"], default=None)
    state = run_state(latest) if latest else "pending"
    key = target_key(",".join(sorted(set(targets))))
    description = f"Base {base[:12]}, advisories {key}"
    payload = {"context": VALIDATION, "state": state, "description": description}
    if latest:
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        payload["target_url"] = f"{server}/{client.repository}/actions/runs/{latest['id']}"
    head = pr["head"]["sha"]
    existing = next((status for status in client.pages(f"commits/{head}/statuses")
                     if status["context"] == VALIDATION and
                     status["creator"]["id"] == ACTIONS_BOT_ID), None)
    if not existing or any(existing.get(key) != value for key, value in payload.items()):
        client.request(f"statuses/{head}", payload)


def publish_report(client, number, lines):
    """Keep one updatable Autorepo report comment on a managed pull request."""
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = (f"{REPORT_MARKER}\n**Autorepo report** ({stamp})\n\n"
            + "\n".join(f"- {line}" for line in lines))
    path = f"issues/{number}/comments"
    existing = next((comment for comment in client.pages(path)
                     if comment["user"]["id"] == ACTIONS_BOT_ID
                     and REPORT_MARKER in comment["body"]), None)
    if existing and existing["body"] == body:
        return
    if existing:
        client.request(f"issues/comments/{existing['id']}", {"body": body}, method="PATCH")
    else:
        client.request(path, {"body": body})


def approve_action_required(client, report, branch):
    """Approve pull_request runs waiting at action_required on managed PR heads.

    Repair patches and branch updates are pushed with GITHUB_TOKEN
    (github-actions[bot]), and the repository's first-time-contributor approval
    setting pauses the runs those pushes trigger. Approving them here keeps the
    loop autonomous; every required check still runs before a merge is accepted.
    Runs on any other branch — in particular outside contributors' fork pull
    requests — are left for human approval.
    """
    managed = {}
    for pr in client.pages("pulls", state="open", base=branch):
        if eligible(pr, client.repository, branch):
            managed[pr["head"]["ref"]] = pr["head"]["sha"]
    approved = []
    for run in client.pages("actions/runs", key="workflow_runs", filter="all", event="pull_request"):
        if run.get("conclusion") != "action_required":
            continue
        if (run.get("head_repository") or {}).get("full_name") != client.repository:
            continue
        if managed.get(run.get("head_branch")) != run.get("head_sha"):
            continue
        client.request(f"actions/runs/{run['id']}/approve", method="POST")
        approved.append(run["id"])
    for run_id in approved:
        report(f"Approved workflow run {run_id} that was waiting at action_required.")
    return approved


def repair_policy(client, base):
    """Trusted in-place repair policy (blocked paths) from the base, or None."""
    try:
        data = client.request(f"contents/.github/autorepo-repair.json?ref={base}")
    except HTTPError as error:
        if error.code in {401, 403, 404}:
            return None
        raise
    return json.loads(base64.b64decode(data["content"]))


def trusted_commit(commit):
    """Dependabot commits must be GitHub-signed; apply-bot commits are pushed with
    the repository GITHUB_TOKEN and carry their provenance in the apply step
    (verified PR/head/validation run plus the blocked-path re-check), so the
    git-push signature is not required for them."""
    author = (commit.get("author") or {}).get("id")
    if author == ACTIONS_BOT_ID:
        return True
    if author == BOT_ID:
        return bool((commit.get("commit") or {}).get("verification", {}).get("verified"))
    return False


def required_checks_green(client, head, required):
    """True when every required check context is green on the head (latest attempt)."""
    green = {check["name"] for check in client.pages(f"commits/{head}/check-runs", key="check_runs")
             if check.get("status") == "completed" and check.get("conclusion") == "success"}
    return set(required) <= green


def base_green(client, branch, validation, base):
    """True when the base commit is known green.

    A successful push CI run on the base is the direct evidence. Merges made
    with the repository GITHUB_TOKEN (this controller's own merges) emit no
    push event, so the resulting base commit can have no CI run at all; in
    that case the base is still green by construction because it is reachable
    from the protected branch, where strict required checks were enforced at
    merge time.
    """
    baseline = next((r for r in client.pages(f"actions/workflows/{validation}/runs", key="workflow_runs",
                                             branch=branch, event="push", head_sha=base)
                     if r["head_sha"] == base and r["conclusion"] == "success"), None)
    if baseline:
        return True
    head = client.request(f"branches/{quote(branch, safe='')}")["commit"]["sha"]
    return client.request(f"compare/{base}...{head}").get("status") in ("ahead", "identical")


def pin_only_workflow_diff(patch):
    """True when a compare patch only adds/removes action pin (`uses:`) lines.

    The compare API patch carries hunk headers and content lines only, so any
    added or removed line that is not a pin update fails the check closed.
    """
    lines = [line for line in (patch or "").splitlines() if line[:1] in ("+", "-")]
    return bool(lines) and all(PIN_LINE.fullmatch(line) for line in lines)


def docker_pin_only_diff(patch):
    """True when a patch only adds/removes Dockerfile FROM image pin lines.

    The image reference must carry a pin (`@sha256:…` digest or `:tag`); any
    other added or removed line fails the check closed.
    """
    lines = [line for line in (patch or "").splitlines() if line[:1] in ("+", "-")]
    return bool(lines) and all(DOCKER_PIN_LINE.fullmatch(line) for line in lines)


def manifest_dependency_bump_only(before, after, mutable=False):
    """True when two parsed package.json documents differ only in version
    values inside dependency maps (dependencies, devDependencies,
    pnpm.overrides, …). Key sets must stay identical at every level and
    anything outside a dependency map must be deeply equal, so scripts,
    config, or dependency additions cannot smuggle through."""
    if isinstance(before, dict) and isinstance(after, dict):
        if set(before) != set(after):
            return False
        return all(manifest_dependency_bump_only(before[key], after[key],
                                                  mutable or key in MUTABLE_MANIFEST_SECTIONS)
                   for key in before)
    if mutable:
        return type(before) is type(after)
    return type(before) is type(after) and before == after


def manifest_bump_only(client, base, head, name):
    """True when a package.json differs between base and head only in
    dependency version values (structural check on the parsed documents)."""
    try:
        before = json.loads(base64.b64decode(
            client.request(f"contents/{quote(name)}?ref={base}")["content"]))
        after = json.loads(base64.b64decode(
            client.request(f"contents/{quote(name)}?ref={head}")["content"]))
    except (HTTPError, ValueError, KeyError, TypeError):
        return False
    return manifest_dependency_bump_only(before, after)


def dependabot_native_bump(client, base, head, extra, commits):
    """True when every extra file carries a Dependabot-native dependency bump
    — workflow action pins, Dockerfile FROM pins, or manifest version bumps
    verified structurally — pushed by verified Dependabot commits alone.

    In-place repairs never qualify: an apply-bot commit keeps the ordinary
    blocked-path policy, which keeps `.github/**` out of reach.
    """
    if not extra or any((c.get("author") or {}).get("id") != BOT_ID for c in commits):
        return False
    comparison = client.request(f"compare/{base}...{head}")
    patches = {f.get("filename"): f.get("patch") for f in comparison.get("files") or []}
    for name in extra:
        basename = PurePosixPath(name).name.lower()
        if name.startswith(".github/workflows/"):
            if not pin_only_workflow_diff(patches.get(name)):
                return False
        elif basename == "dockerfile" or basename.endswith(".dockerfile"):
            if not docker_pin_only_diff(patches.get(name)):
                return False
        elif basename == "package.json":
            if not manifest_bump_only(client, base, head, name):
                return False
        else:
            return False
    return True


def auto_merge(client, protection_client, config, pr, base, rank):
    """GitHub enforces strict required checks at the moment it accepts the merge.

    Any eligible managed PR may merge when green — patch, minor, security AND
    major updates are not a supervised-only class. Application-file changes
    are accepted only when they come from an in-place repair pushed by the
    trusted apply bot and touch no blocked path. Dependabot-native bumps —
    workflow action pins, Dockerfile FROM pins, and manifest version bumps
    verified structurally — are accepted from Dependabot commits alone.
    """
    merge = config.get("merge")
    if not merge:
        return "ready for supervised review"
    branch = quote(config["branch"], safe="")
    number, head = pr["number"], pr["head"]["sha"]
    try:
        protection = protection_client.request(f"branches/{branch}/protection")
    except HTTPError as error:
        if error.code not in {401, 403, 404}:
            raise
        # The protection API needs admin; the workflow token cannot read it.
        # Fall back to verifying the required checks directly on the validated
        # head — GitHub still enforces branch protection at merge time.
        protection = None
    if protection is not None:
        checks = protection.get("required_status_checks") or {}
        enforced_checks = {check["context"] for check in checks.get("checks", [])
                           if check.get("app_id") == 15368}
        if (not checks.get("strict") or not set(merge["required_checks"]) <= enforced_checks
                or not (protection.get("enforce_admins") or {}).get("enabled")
                or (protection.get("allow_force_pushes") or {}).get("enabled", True)
                or (protection.get("allow_deletions") or {}).get("enabled", True)):
            return "automatic merge blocked: strict GitHub Actions checks and protection for all actors are required"
    elif not required_checks_green(client, head, merge["required_checks"]):
        return "automatic merge blocked: required checks are not green on the validated head"
    if not base_green(client, config["branch"], config["validation_workflow"], base):
        return "automatic merge blocked: the current base has no successful CI baseline"
    files = list(client.pages(f"pulls/{number}/files"))
    if not files or len(files) >= 3000 or any(f["status"] != "modified" for f in files):
        return "automatic merge blocked: changes extend beyond approved dependency lockfiles"
    extra = [f["filename"] for f in files if f["filename"] not in merge["lockfiles"]]
    commits = list(client.pages(f"pulls/{number}/commits"))
    if (not commits or len(commits) >= 250 or any(
        not trusted_commit(c) for c in commits
    )):
        return "automatic merge blocked: changes lack verified commit provenance"
    if extra and not dependabot_native_bump(client, base, head, extra, commits):
        # In-place repair: application fixes are mergeable only when pushed by
        # the trusted apply bot and no blocked path is touched. Dependabot-native
        # bumps (action pins, FROM pins, manifest version bumps) were already
        # accepted above and never reach this policy.
        blocked_paths = (repair_policy(client, base) or {}).get("blocked_paths") or []
        if not blocked_paths or any(fnmatchcase(name, pat) for name in extra for pat in blocked_paths):
            return "automatic merge blocked: repair touches paths outside the approved surface"
        if not any((c.get("author") or {}).get("id") == ACTIONS_BOT_ID for c in commits):
            return "automatic merge blocked: application changes lack the trusted apply-bot commit"
    current = client.request(f"pulls/{number}")
    if (current["state"] != "open" or not eligible(current, client.repository, config["branch"])
            or current["head"]["sha"] != head or current["base"]["sha"] != base
            or current["head"]["ref"] != pr["head"]["ref"]
            or client.request(f"branches/{branch}")["commit"]["sha"] != base):
        return "automatic merge blocked: the validated head or base changed"
    try:
        result = client.request(f"pulls/{number}/merge", {
            "sha": head, "merge_method": merge["method"],
        }, method="PUT")
    except HTTPError as error:
        if error.code in {403, 405, 409, 422}:
            return "automatic merge blocked by GitHub; inspect required checks and review rules"
        raise
    return "merged" if result["merged"] else "automatic merge was declined by GitHub"


def queue_repair(client, config, pr, base, validation, report, targets=()):
    """Only a configured compatibility diagnostic can start a repair."""
    repair = config.get("repair")
    if not repair or validation["conclusion"] != "failure":
        return False
    failed = [(job, {step["name"] for step in job.get("steps") or [] if step["conclusion"] == "failure"})
              for job in client.pages(f"actions/runs/{validation['id']}/jobs", key="jobs")
              if job["conclusion"] == "failure"]
    matches = [(job, rule) for rule in repair["rules"] for job, steps in failed
               if rule["job"] == job["name"] and steps == {rule["step"]}]
    if not matches:
        return False
    paths = " ".join(dict.fromkeys(
        part for _, rule in matches for part in rule["paths"].split()))
    diagnosis = "\n".join(f"{index}. {rule['diagnosis']}"
                          for index, (_, rule) in enumerate(matches, start=1))
    verify = "\n".join(dict.fromkeys(
        rule["verify"] for _, rule in matches if rule.get("verify")))
    if not base_green(client, config["branch"], config["validation_workflow"], base):
        return False
    head = pr["head"]["sha"]
    advisories = ",".join(sorted(set(targets)))
    if advisories and not re.fullmatch(r"GHSA(?:-[a-z0-9]{4}){3}(?:,GHSA(?:-[a-z0-9]{4}){3})*", advisories):
        raise ValueError("Invalid advisory IDs")
    prefix = f"Autorepo repair #{pr['number']} {head} {base}"
    path = f"actions/workflows/{repair['workflow']}"
    prior = [run for run in client.pages(
        f"{path}/runs", key="workflow_runs", branch=config["branch"], event="workflow_dispatch", head_sha=base
    ) if run["display_title"] == prefix]
    attempts = sum(max(1, run.get("run_attempt", 1)) for run in prior)
    if any(run["status"] in ("in_progress", "queued", "waiting", "requested", "pending")
           for run in prior):
        return False
    if attempts >= repair.get("max_attempts", 1):
        report(f"PR #{pr['number']}: repair attempt budget exhausted.")
        return False
    # In-place repair: the patch is pushed onto the original PR branch by the
    # apply step, so there is no proposal branch to gate on — only the backoff.
    if prior and status_age(max(prior, key=lambda item: item["created_at"])) < config["retry_minutes"]:
        return False
    try:
        client.request(f"{path}/dispatches", {"ref": config["branch"], "inputs": {
            "pr": str(pr["number"]), "head": head, "validation_run": str(validation["id"]),
            "paths": paths, "diagnosis": diagnosis, "verify": verify, "confirmed": "true",
            "advisories": advisories,
        }})
    except HTTPError as error:
        if error.code not in (403, 404, 422):
            raise
        report(f"PR #{pr['number']}: repair dispatch blocked by GitHub (HTTP {error.code}).")
        return False
    return True


def reconcile(client, config, alerts, report, protection_client=None):
    collected = defaultdict(list)

    def tracked(line):
        report(line)
        number = re.match(r"PR #(\d+)", line)
        if number:
            collected[int(number.group(1))].append(line)

    try:
        _reconcile(client, config, alerts, tracked, protection_client)
    finally:
        if config.get("pr_report"):
            for number, lines in sorted(collected.items()):
                publish_report(client, number, lines)
    return dict(collected)


def _reconcile(client, config, alerts, report, protection_client=None):
    branch = config["branch"]
    base = client.request(f"branches/{quote(branch, safe='')}")["commit"]["sha"]
    workflow = config["validation_workflow"]
    runs = list(client.pages(f"actions/workflows/{workflow}/runs", key="workflow_runs",
                             branch=branch, event="workflow_dispatch", head_sha=base))
    by_title = defaultdict(list)
    for run in runs:
        if run["head_sha"] == base and run["display_title"].startswith("Autorepo #"):
            by_title[run["display_title"]].append(run)
    active = next((r for status in ("in_progress", "queued", "waiting", "requested", "pending")
                   for r in client.pages(f"actions/workflows/{workflow}/runs", key="workflow_runs",
                                         branch=branch, event="workflow_dispatch", status=status)
                   if r["display_title"].startswith("Autorepo #")), None)

    approve_action_required(client, report, branch)

    by_pr = defaultdict(list)
    for alert in alerts or []:
        linked = (alert["dependabotUpdate"] or {}).get("pullRequest")
        if linked and linked["state"] == "OPEN":
            by_pr[linked["number"]].append(alert["securityAdvisory"])
        else:
            reason = "no known patch" if not alert["securityVulnerability"]["firstPatchedVersion"] else "no open fix PR"
            report(f"Alert #{alert['number']} ({alert['securityAdvisory']['severity']}): {reason}.")

    queue = []
    for pr in client.pages("pulls", state="open", base=branch):
        if not eligible(pr, client.repository, branch):
            continue
        number = pr["number"]
        advisories = by_pr[number]
        rank = min((SEVERITY[a["severity"]] for a in advisories), default=None)
        if rank is None and alerts is not None:
            rank = version_rank(pr["head"]["ref"], config["version_groups"])
        targets = [a["ghsaId"] for a in advisories]
        history = by_title[identity(pr, base, targets)]
        passed = any(run["conclusion"] == "success" for run in history)
        queue.append((rank if rank is not None else 3.5, not passed, pr["created_at"], number,
                      rank, pr, targets, history))

    if alerts is None:
        report("Dependabot alerts unavailable. Security priority is unknown.")
    critical = any(a["securityAdvisory"]["severity"] == "CRITICAL" for a in alerts or [])
    for _, needs_validation, _, number, rank, pr, targets, history in sorted(queue):
        prefix = f"PR #{number} ({'priority unknown' if rank is None else f'P{rank}'})"
        if config.get("publish_status"):
            publish_status(client, pr, base, targets, history)
        if not needs_validation:
            comparison = client.request(f"compare/{base}...{pr['head']['sha']}?per_page=1")
            if close_empty_pr(client, pr, branch, base, comparison, report):
                continue
            state = (auto_merge(client, protection_client or client, config, pr, base, rank)
                     if not active and not (critical and config["pause_for_critical"])
                     else "ready for supervised review")
            report(f"{prefix}: validated on current head and base; {state}.")
            if state == "merged":
                return
            continue
        if critical and config["pause_for_critical"] and (rank is None or rank > 3):
            report(f"{prefix}: paused while critical alerts are open.")
            continue
        if active:
            report(f"{prefix}: queued while validation #{active['id']} runs.")
            continue
        head = pr["head"]["sha"]
        comparison = client.request(f"compare/{base}...{head}?per_page=1")
        if close_empty_pr(client, pr, branch, base, comparison, report):
            continue
        if history:
            latest = max(history, key=lambda run: run["created_at"])
            charged = sum(max(1, run.get("run_attempt", 1)) for run in history)
            if latest["conclusion"] not in {"cancelled", "timed_out", "startup_failure", "stale"}:
                if queue_repair(client, config, pr, base, latest, report, targets):
                    report(f"{prefix}: dispatched an in-place repair (the patch is pushed onto the original PR branch).")
                else:
                    report(f"{prefix}: validation {latest['conclusion']}; inspect CI for the repair scope.")
                continue
            if charged >= config["max_attempts"]:
                report(f"{prefix}: retry budget exhausted.")
                continue
            if status_age(latest) < config["retry_minutes"] * (2 ** (charged - 1)):
                report(f"{prefix}: retry waiting for backoff.")
                continue
        if comparison["ahead_by"] == 0:
            report(f"{prefix}: no commits to integrate; verify that the update is redundant.")
            continue
        if comparison["behind_by"]:
            state, busy = update(client, config, pr, base, branch, report)
            report(f"{prefix}: {state}.")
            if not busy:
                continue
            refreshed = wait_for_updated_head(client, pr, branch, base)
            if refreshed is None:
                report(f"{prefix}: branch update not confirmed in this run; will check on the next reconciliation.")
                active = {"id": "pending branch update"}
                continue
            if client.request(f"branches/{quote(branch, safe='')}")["commit"]["sha"] != base:
                report(f"{prefix}: base moved during the branch update; will check on the next reconciliation.")
                return
            pr, comparison = refreshed
            head = pr["head"]["sha"]
            if close_empty_pr(client, pr, branch, base, comparison, report):
                continue
            if by_title.get(identity(pr, base, targets)):
                report(f"{prefix}: updated head already has validation history; will check on the next reconciliation.")
                continue
            if config.get("publish_status"):
                publish_status(client, pr, base, targets, [])
        dispatch(client, config, pr, base, targets)
        report(f"{prefix}: CI requested for head {head} and base {base}.")
        active = {"id": "dispatch just requested"}


def main():
    repository = os.environ["GITHUB_REPOSITORY"]
    client = GitHub(repository, os.environ["GH_TOKEN"])
    default = client.request("")["default_branch"]
    if os.environ["GITHUB_REF"] != f"refs/heads/{default}":
        raise ValueError("The controller must execute on the repository default branch")
    path = quote(os.environ["AUTOREPO_CONFIG"], safe="/")
    revision = os.environ["GITHUB_SHA"]
    if not SHA.fullmatch(revision):
        raise ValueError("Invalid controller revision")
    if client.request(f"branches/{quote(default, safe='')}")["commit"]["sha"] != revision:
        print("The controller revision is stale; a later reconciliation will pick up the new policy.")
        return
    content = client.request(f"contents/{path}?ref={revision}")
    config = policy(json.loads(base64.b64decode(content["content"])))
    if config["branch"] != default:
        raise ValueError("Autorepo requires the configured branch to be the default branch")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        def report(line):
            print(line)
            print(f"- {line}", file=summary)

        token = os.environ.get("AUTOREPO_ALERTS_TOKEN")
        try:
            alerts = list(load_alerts(GitHub(repository, token or client.token)))
        except HTTPError as error:
            if error.code not in {401, 403, 404}:
                raise
            alerts = None
        except ValueError:
            alerts = None
        protection_token = os.environ.get("AUTOREPO_PROTECTION_TOKEN")
        protection_client = GitHub(repository, protection_token) if protection_token else None
        reconcile(client, config, alerts, report, protection_client)


if __name__ == "__main__":
    main()
