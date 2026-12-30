# Semgrep Remediation Agent

Semgrep Remediation Agent turns eligible Semgrep Code findings into **draft GitHub pull requests**. Each draft explains the fix and records which checks passed on the proposed commit.

The TypeScript worker uses Flue with MiniMax (default), OpenAI or Anthropic to propose source changes. It reruns Semgrep Pro, builds the patched commit and runs the repository’s tests before opening a draft. The agent never approves or merges a PR.

## Quickstart

Install [Node.js 24.14 or later with npm](https://nodejs.org/en/download) and [Git](https://git-scm.com/downloads). In a trusted directory **outside the repository you want to inspect**, get the worker and build it once.

```sh
git clone https://github.com/shaversj/semgrep-remediation-agent.git
cd semgrep-remediation-agent
npm ci
npm run build
```

### Inspect a real repository

Install [Docker](https://docs.docker.com/get-started/get-docker/) and start its daemon. Choose a small repository with regular UTF-8 files and a completed Semgrep Code scan on the latest default branch commit. [Binary files, symlinks and submodules are unsupported](docs/architecture.md#scope). If you’re upgrading a legacy worker, [back up and migrate](docs/setup.md#migrate-an-existing-worker) first.

```sh
npm run setup
```

Enter the exact GitHub `owner/repo`. The [guide](docs/setup.md#guided-inspection) checks your host and walks you through GitHub App and Semgrep access. Review the commit and rules, then type `yes` to run one local Semgrep Pro inspection. You’ll see counts for upstream issues, reproduced findings and skips. No model key is needed. Repairs and scheduling stay off.

To add another repository, grant the same App access and run the guide again from this worker. It reuses your credentials, deployment when unambiguous, and cached rules. Each repository keeps its own settings.

```sh
npm run setup -- owner/another-repo
```

### Try the offline demo

Run all 16 scripted scenarios and the rest of the test suite with `npm test`. No Docker, credentials or target repository are needed. To see just the grouping example, run

```sh
npm test -- test/evals/runner.test.ts -t E06
```

E06 passes when the worker groups five vulnerable SQLite lookups into **one simulated draft** and requests review once.

## How a finding reaches review

1. **Reproduce the finding.** The worker checks the scanned commit against the default branch and confirms the rule and source location locally.
2. **Plan the fix.** The agent inspects the affected code and its callers. It groups findings that share a cause or repair pattern, including duplicate findings in identical sibling files. When the agent declines a finding, the worker records the reason for that finding and continues diagnosing the others in the same component.
3. **Verify and retry.** The targeted findings must disappear without new matches. The build and tests run in isolated containers. Retries start from the original source with scoped feedback from the previous patch. Each issue gets up to three repair attempts, including failed draft CI checks. Flue retries temporary model failures within the request. A confirmed outage before a decision costs no repair attempt.
4. **Request review.** The draft shows the rationale, changed files, rule IDs, commit and test evidence. The worker waits for required GitHub Actions checks before requesting human review.

## Connect repositories

For manual setup or to review component suggestions, follow [Connect a repository](docs/setup.md#connect-a-repository). Check the saved mode before running `npm start` because it can start repairs on an approved connection.

```sh
npm run connect -- owner/repo
npm run doctor -- owner/repo
npm start -- owner/repo
npm run status -- owner/repo
```

Connection previews suggested components, commands, reviewers and draft checks. New connections pin GitHub’s repository ID and start in **inspect** with scheduling off. Review the [example configuration](docs/worker.example.json) and approve source access, providers and isolated checks before enabling repairs.

| Mode | What the worker does | Sends source to the selected model | Writes to GitHub |
| --- | --- | --- | --- |
| `inspect` (default) | Reproduces findings locally | No | No |
| `verify` | Generates and tests local fixes | Yes | No |
| `publish` | Opens verified drafts and requests review | Yes | Yes |

Run [`doctor` and `status`](docs/setup.md#check-readiness-and-progress) between worker runs. `doctor` checks local prerequisites and reads GitHub and Semgrep metadata for the saved mode. `status` works offline and shows pending repairs, PR numbers, remaining attempts and guidance for blocked or exhausted jobs. Omit the repository name to check all connections. Neither command starts repairs or calls a model.

To see why the worker skipped findings, run `npm run --silent status -- owner/repo --scan 142`. Replace `142` with a Semgrep scan ID recorded in the repository’s active mode.

`npm start` runs the sole repository once. With multiple repositories, pass a name as above or select a [matching configuration file](docs/setup.md#connect-a-repository). `npm run schedule` runs one [scheduled batch](docs/setup.md#rollout) and exits. It checks pending drafts first, then handles enabled repositories one at a time. A host timer supplies the five-minute cadence.

To pause one repository, apply its settings with `scheduled` set to `false`. Keep the private `.state/` directory, including `remediation.sqlite` and Git archives, across restarts.

## Evaluate the agent

After building, run `npm run evals -- --scripted` for a credential-free Vitest Evals report. Open it with `npm run evals:report -- --scripted`.

For live runs, [set up Docker, credentials and rules](docs/setup.md#local-prerequisites) first. Live runs spend model credits and simulate GitHub delivery. Choose a [catalog model](docs/setup.md#choose-a-model) with `FLUE_MODEL` in the worker’s `.env` or override it for one command. Blank settings are ignored. The default is `minimax/MiniMax-M4`.

```sh
FLUE_MODEL=openai/gpt-5.4-mini npm run evals -- -t E01
npm run evals -- -t E03    # One live scenario with the configured model
npm run evals              # All 16, also available as npm run eval
npm run evals:report       # Local dashboard
npm run evals:benchmark    # Five sequential suites, 80 trials
npm run evals:compare      # Latest benchmark and a compatible baseline
```

The dashboard and private scorecards share one grading decision per trial. Keep `.state/` local. GitHub Actions runs offline checks on PRs and limits live evaluations to trusted `main` runs. Expand a [failed scenario](docs/testing.md#github-actions) in the job summary to see where it stopped and which attempts reached verification.

See the [scenario list and scoring guide](docs/testing.md) or explore the [architecture and trust boundaries](docs/architecture.md).
