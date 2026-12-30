import { execFileSync } from "node:child_process";
import { statSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { appFor, ConfigurationError, load, repository } from "./config.js";
import type { Config } from "./config.js";
import { repositoryFiles, repositoryInfo } from "./connect.js";
import { hostEnv, semgrepImage } from "./container.js";
import { remaining } from "./deadline.js";
import { githubRequest } from "./github.js";
import { findProject, linkFailures, semgrepRequest } from "./intake.js";
import { ModelConfigurationError } from "./providers.js";
import { policyRules, selectPacks, snapshot } from "./rules.js";
import { Store } from "./state.js";
import type { Skipped } from "./state.js";
import { safeFailure, sensitive } from "./tools.js";

export function available(command: string, ...args: string[]) {
  try {
    execFileSync(command, args, {
      env: hostEnv,
      stdio: "ignore",
      timeout: remaining(10000),
    });
    return true;
  } catch {
    return false;
  }
}

async function doctor(c: Config) {
  const { repo, mode } = c;
  const issues: string[] = [];
  if (!available("git", "--version")) issues.push("Git unavailable");
  if (!available("docker", "version")) issues.push("Docker unavailable");
  else {
    if (!available("docker", "image", "inspect", semgrepImage))
      issues.push("Missing pinned Semgrep image");
    if (mode !== "inspect") {
      for (const component of c.components)
        if (!available("docker", "image", "inspect", component.checks.image))
          issues.push("Missing check image for " + component.name);
    }
  }

  let api: string | undefined;
  try {
    api = load(c).api;
  } catch (error) {
    issues.push(
      error instanceof ConfigurationError ||
        error instanceof ModelConfigurationError
        ? error.message
        : "Check worker environment settings",
    );
  }
  if (api) {
    try {
      const match = await findProject(
        c.deployment,
        repo,
        c.branch,
        semgrepRequest(api),
      );
      if (match.project !== c.project || match.branchId !== c.branchId)
        issues.push("Semgrep project or branch changed");
    } catch {
      issues.push("Check Semgrep API access, project and primary branch");
    }
  }

  let paths: string[] = [];
  try {
    const app = await appFor(repo, c.githubId);
    if (app.bot !== c.bot) issues.push("GitHub App bot changed");
    for (const permission of app.missing[mode])
      issues.push("Missing GitHub permission " + permission);
    // Check the configured grants without ever minting the publisher's writer.
    if (!app.missing.inspect.length) {
      const github = githubRequest(await app.access("inspect"));
      const info = await repositoryInfo(repo, github);
      if (
        info.branch !== c.branch ||
        (c.githubId && info.githubId !== c.githubId)
      )
        issues.push("GitHub repository or default branch changed");
      else
        paths = (await repositoryFiles(info.get, c.branch)).map(
          (file) => file.path,
        );
    }
  } catch {
    issues.push(
      "Check GitHub App credentials, installation and repository access",
    );
  }
  try {
    snapshot(paths, ".state/pro-rules", c.policyFiles.flatMap(policyRules));
  } catch {
    const { languages } = selectPacks(paths);
    issues.push(
      "Check pinned rule packs and policy files" +
        (languages.length ? " for " + languages.join(", ") : ""),
    );
  }
  return { repo, mode, ready: issues.length === 0, issues };
}

const skipActions: Record<string, string> = {
  ...linkFailures,
  "Already recorded": "Check the existing repair before expecting new work.",
  Unknown: "Compare the finding with the scan and local reproduction evidence.",
  "Outside eligible status or branch":
    "Check the finding status, project and primary branch.",
  "No unique component":
    "Check that exactly one approved component covers the file.",
  "Excluded source path": "Check the file type and configured test roots.",
  "Source unavailable for model":
    "Check source access and file size without disabling sensitive data filters.",
  "Diagnosis declined (already_protected)":
    "Verify that the existing safeguard covers the finding.",
  "Diagnosis declined (missing_context)":
    "Check that the relevant callers are available for diagnosis.",
  "Diagnosis declined (unsafe_change)":
    "Review the proposed repair boundary manually.",
  "Model unavailable": "Check provider access and credentials.",
  "Model temporarily unavailable":
    "Check provider availability before the next scan.",
  "Model timed out": "Check model availability and request duration.",
  "Diagnosis unavailable":
    "Check the diagnosis inputs and provider availability.",
};

function safeId(id: string) {
  return /^[\w-]+$/.test(id) && !sensitive.test(id);
}

function scanDetails(id: string, records: Skipped[]) {
  const skipped = [];
  let warning: string | undefined;
  if (!records.length)
    warning = "No skips recorded. This alone does not confirm inspection.";
  for (const record of records) {
    if (record.id === "scan:" + id && record.reason === "Stale base") {
      warning = "Stale base. Check for a scan of the current branch tip.";
      continue;
    }
    if (!safeId(record.id)) throw Error("Invalid finding ID");
    const reason = Object.hasOwn(skipActions, record.reason)
      ? record.reason
      : safeFailure(Error(record.reason), "Unknown");
    let reconsideration = "new-scan";
    if (reason === "Already recorded") reconsideration = "existing-job";
    else if (reason === "Unknown") reconsideration = "unknown";
    skipped.push({
      id: record.id,
      reason,
      reconsideration,
      next: skipActions[reason] ?? skipActions["Diagnosis unavailable"],
    });
  }
  return { id, skipped, warning };
}

export async function run([command, name, ...extra]: string[]) {
  const [flag, scan] = extra;
  const scanRequest =
    command === "status" &&
    name &&
    flag === "--scan" &&
    extra.length === 2 &&
    safeId(scan);
  if (
    !["status", "doctor"].includes(command) ||
    (extra.length && !scanRequest) ||
    (name !== undefined && !repository.safeParse(name).success)
  ) {
    console.error(
      "Usage: npm run doctor [-- owner/repo] or npm run status [-- owner/repo [--scan ID]]",
    );
    return false;
  }
  const configs: Config[] = [];
  const rows: unknown[] = [];
  let ok = true;
  let store: Store | undefined;
  try {
    if (statSync(".state/remediation.sqlite", { throwIfNoEntry: false })) {
      store = new Store(".state", { readOnly: true });
      const ids = store.repositoryIds();
      if (name && !ids.includes(name)) {
        console.error("Unknown repository");
        return false;
      }
      for (const id of name ? [name] : ids) {
        try {
          const c = store.repository(id)!;
          if (command === "doctor") {
            configs.push(c);
            continue;
          }
          let details;
          if (scan) {
            const records = store.ledger(c).skipped(scan);
            if (!records) {
              console.error("Unknown scan for the active mode " + c.mode);
              return false;
            }
            details = scanDetails(scan, records);
          }
          for (const row of store.status(c))
            rows.push(row.active && details ? { ...row, scan: details } : row);
        } catch {
          ok = false;
          const repo =
            repository.safeParse(id).success && !sensitive.test(id)
              ? id
              : undefined;
          rows.push({
            repo,
            issues: [
              scan
                ? "Invalid saved settings, jobs or scan"
                : "Invalid saved settings or jobs",
            ],
          });
        }
      }
    }
  } catch {
    console.error(
      "Worker database busy or invalid. Check saved settings and retry between runs.",
    );
    return false;
  } finally {
    // Release the read transaction before network or Docker calls.
    store?.close();
  }
  if (!rows.length && !configs.length && (name || command === "doctor")) {
    console.error("No connected repository. Run connect or migrate first.");
    return false;
  }
  for (const c of configs) {
    const result = await doctor(c);
    rows.push(result);
    if (!result.ready) ok = false;
  }
  console.log(JSON.stringify(rows, null, 2));
  return ok;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  if (!(await run(process.argv.slice(2)))) process.exitCode = 1;
}
