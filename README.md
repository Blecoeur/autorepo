# Autorepo

Autorepo schedules GitHub Dependabot pull requests. Each repository defines its own Dependabot groups, CI jobs, security scanner, and merge policy. The controller uses GitHub as its state store and requires Python 3.11+ on the runner.

## Wiring a repository

1. Configure Dependabot version and security updates on the default branch, including the native groups you want to prioritize. The GitHub Dependabot settings page shows whether alerts and security updates are enabled. Add weekly schedules, a one-day cooldown for version updates where supported, and project-specific package exclusions in `.github/dependabot.yml`.
2. Copy [the example policy](examples/autorepo.json) to `.github/autorepo.json`. Group names map to P4–P7. The controller reads security priorities through GitHub's alert-to-PR associations when those are available. Unlinked alerts appear in the Actions summary, and the controller flags uncertain PR priority.
3. Add a trusted controller workflow on the default branch. Invoke `OWNER/autorepo@COMMIT_SHA` in a GitHub-hosted job with `actions: write`, `contents: write`, `pull-requests: write`, and `statuses: write`. Use a repository-wide concurrency group with `cancel-in-progress: false`. Useful wakeups are `pull_request_target` for the default branch, `workflow_run: completed` for the validation workflow, `push` on the default branch, `workflow_dispatch`, and a scheduled reconciliation. Keep the controller job free of candidate checkout and execution. Pull-request events are wakeups, and the controller reconstructs the queue through GitHub APIs.
4. Add `workflow_dispatch` string inputs `pr`, `head`, `base`, `advisories` and `key` to the project's existing CI. Use the run name expression `format('Autorepo #{0} {1} {2} {3}', inputs.pr, inputs.head, inputs.base, inputs.key)` for controller dispatches. Before running candidate code, call `OWNER/autorepo/validate@COMMIT_SHA` with those inputs and the trusted branch. Make every required validation job depend on that guard for Autorepo runs. Check out the validated head explicitly with credential persistence disabled. Use GitHub-hosted candidate jobs with read-only permissions, no repository secrets, and isolated caches. Run existing tests and an ecosystem scanner, comparing the findings against the base and checking the supplied advisory IDs. Keep all required jobs non-optional.
5. To enable security ranking, pass a short-lived installation token from a repository-scoped GitHub App with **Dependabot alerts: read**. Check the scheduling and validation results before suppressing regular full CI for queued Dependabot PRs. Keep the human and default-branch CI paths active.

A validation result identifies the head, base, and advisory set. The scheduler can reuse a success for that state. It updates one stale branch at a time. GitHub's branch update endpoint is conditional on the current head and will reject some conflicts. For rejected updates, the scheduler closes the pull request with an explanatory comment: GitHub refuses `update-branch` on conflicting branches, and Dependabot ignores `@dependabot` commands posted by the workflow bot (the Actions token has no push access in Dependabot's view), so a recreate request would park the PR forever. Closing the PR lets Dependabot regenerate it against the current base on its next scheduled run if the update is still applicable. Alternatively, inspect the lockfile conflict and regenerate the lockfile with the project's package manager. Actions interruptions and infrastructure-level conclusions can retry with exponential backoff. Test failures are surfaced for diagnosis. GitHub workflow history and commit statuses record the attempts. Set `publish_status: true` in the JSON policy to publish the `autorepo/validation` commit status on managed PR heads. Set `pr_report: true` to also keep a single updatable `Autorepo report` comment on each managed pull request, listing the latest reconcile decision for that PR so the queue state is visible without opening the Actions logs.

## Merge policy

Supervised review is the default. Optional auto-merge requires verified commits (Dependabot, or the trusted apply bot for in-place repairs), a successful baseline run on the current base, and classic branch protection with strict required GitHub Actions checks, enforced admins, and disabled force pushes and deletion. Patch, minor, security AND major updates are all eligible — semver majors are not a supervised-only class. Lockfile-only PRs always qualify; Dependabot-native bumps — workflow action pins, Dockerfile `FROM` pins, and manifest version bumps verified structurally (only dependency-map values may differ) — qualify from verified Dependabot commits alone; other application-file changes qualify only when those changes come from an in-place repair (a verified `github-actions[bot]` commit) and touch no path in `.github/autorepo-repair.json`'s `blocked_paths`. The optional `protection-token` lets a scoped App read that branch protection without giving the controller its administration credentials. For example:

```json
"merge": {
  "method": "squash",
  "required_checks": ["CI / Tests", "CI / Dependency scan"],
  "lockfiles": ["pnpm-lock.yaml"]
}
```

The controller re-reads the PR and default branch before asking GitHub to merge the verified head. GitHub's strict checks must be configured and enforced on the actual PR. Dispatch results in GitHub are normally associated with the workflow revision. A project that suppresses full PR CI can use `publish_status` and require the `autorepo/validation` status from GitHub Actions after verifying the live workflow and strict branch protection. Review security updates, major changes, workflow edits beyond pure action pin bumps, Dockerfile edits beyond `FROM` pins, and manifest edits beyond dependency version bumps manually. Caveats and setup details are described in [GitHub's branch protection documentation](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches).

## Mistral Vibe repair

The `repair` composite action accepts an exact, failed Autorepo validation
run, a reproduced dependency incompatibility, and optional repair path hints.
A project provides the trusted JSON policy in `.github/autorepo-repair.json`
and keeps its validation workflow and test commands in its own repository. A
configured CI failure rule can dispatch a repair automatically after the
current base passes CI. When several jobs fail in one validation run, the
first configured rule matching any failed job wins. Without that rule, a maintainer confirms the diagnosis
and starts the repair from the default branch. Audit, infrastructure, and
unclassified failures stay in the deterministic workflow.

The action verifies the PR, head, and base against GitHub, checks out the
verified head without credentials, and runs the official Mistral Vibe CLI on
the runner through uv and the pinned lockfile in this directory. The prompt
carries the reviewed diagnosis, the dependency diff, the optional path hints,
and the policy's `blocked_paths` list. Set `allow_bash: true` to keep the Bash
tool enabled; without it, Vibe can still edit files but cannot run shell
commands. The policy's token, price, and time limits bound the run; set `max_tokens: 0` and/or `timeout_seconds: 0` to remove that cap (the workflow job timeout still applies).

`blocked_paths` is the single edit policy. Every path Vibe modified, created,
or deleted must avoid all patterns in that list, for example `.github/**`,
`**/*.test.*`, or `package.json`. The blocklist is stated in the prompt, and
after the run Autorepo re-checks it deterministically by diffing the checkout
against the verified head with a temporary index, rejecting blocked paths,
mode changes, binaries, oversized patches, and credential-looking content.
Renames are checked as a deletion and an addition. The artifact records the
PR, validation run, head, base, attempt, and the usage reported by the Vibe
run.

The consuming workflow then applies the patch **in place** with the
`OWNER/autorepo/apply@COMMIT_SHA` composite action: it re-verifies provenance
(open Dependabot PR, exact head, failed validation run), re-checks the patch
against `blocked_paths`, pushes it onto the PR's own head branch, and comments
on the PR. No separate repair PR is opened — the PR keeps its `dependabot[bot]`
author, CI re-runs on the new head, and the ordinary merge policy applies. The
repair (propose) job still receives read-only GitHub permissions; only the
apply job gets `contents: write`. Vibe runs with the dedicated Mistral API key
and ordinary runner network access: the prompt blocklist is guidance, not
isolation, so treat the patch as untrusted and keep the propose job
unprivileged. The CLI cost setting is indicative.

If the default branch moves while a repair run is in progress, the proposal is
not discarded as long as the PR head is unchanged: the patch is head-relative,
so it is still published and applied in place, and CI plus the controller's
next validation run judge it against the new base (the provenance records
`base_moved: true`). Only a moved PR head (Dependabot recreating the PR)
invalidates the run — that case still reports "Repair context changed", and
the fresh head re-enters the ordinary validate → repair path.

GitHub access inside the repair job: headless runners cannot complete the connector OAuth flow, so the action passes the job's read-only `github.token` to Vibe as `GH_TOKEN`/`GITHUB_TOKEN` for authenticated `gh`/API fallback. To make the Mistral `github` connector itself functional, install the Mistral GitHub App (`https://github.com/apps/mistralai/installations/new`) on the target repositories, connect GitHub in the Mistral console, and use a `MISTRAL_API_KEY` with personal (not shared-only) connector access.

## Maintenance release drafts

The optional `release` composite action creates a GitHub release draft for
an exact default-branch revision with successful push CI. The operator
supplies the new semantic version tag, reviewed fixed and remaining advisory
IDs, and the reviewed Vibe repair PRs. Call it from a serialized manual
workflow with `actions: read` and `contents: write`. Review the draft and
publish it through the project's normal release process.

Run the local scheduler tests with `python3 -m unittest discover -s tests -v`.
