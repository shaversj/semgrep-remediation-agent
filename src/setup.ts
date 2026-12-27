import { execFileSync } from "node:child_process";
import { createInterface } from "node:readline/promises";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { existsSync, lstatSync, realpathSync, readFileSync } from "node:fs";
import { relative, sep, join } from "node:path";
import { appFor, repository, workerSettings } from "./config.js";
import {
  connectionDefaults,
  repositoryFiles,
  repositoryInfo,
  UnsupportedEntry,
} from "./connect.js";
import { branchTip, githubRequest } from "./github.js";
import { client, findProject, pending, semgrepRequest } from "./intake.js";
import { available } from "./operator.js";
import {
  selectPacks,
  packPath,
  digest,
  policyRules,
  snapshot,
  preparePacks,
} from "./rules.js";
import { hostEnv, semgrepImage, safePath } from "./container.js";
import { remaining, within, RepositoryTimeout } from "./deadline.js";
import { sensitive } from "./tools.js";
import { Store } from "./state.js";
import type { Inspection } from "./state.js";
import { inspectOnce } from "./worker.js";

class Stop extends Error {}
const busy =
  "Worker busy. Wait for the active run to finish, then retry setup.";
const changed =
  "Connection changed. Review the saved repository, App, project and branch with the administrator before retrying.";

function privateFile(path: string) {
  const file = lstatSync(path);
  if (!file.isFile() || file.uid !== process.getuid?.() || file.mode & 0o077)
    throw new Stop(
      "Credentials must be regular files readable only by their owner. Fix the file permissions on the worker and retry.",
    );
}

function savedSettings(store: Store | undefined, repo: string) {
  const saved = store?.repository(repo);
  if (
    !saved &&
    store?.repositoryIds().some((id) => id.toLowerCase() === repo.toLowerCase())
  )
    throw new Stop("Use the exact GitHub spelling shown by npm run status.");
  if (saved && (!saved.githubId || saved.scheduled || saved.mode !== "inspect"))
    throw new Stop(
      "Setup requires a pinned, unscheduled inspect connection. Ask the administrator to review the connection with npm run configure -- --show " +
        repo +
        ".",
    );
  return { saved, deployment: saved?.deployment ?? store?.sharedDeployment() };
}

function readRegistry<T>(read: (store?: Store) => T) {
  if (!existsSync(".state/remediation.sqlite")) return read();
  const store = new Store(".state", { readOnly: true });
  try {
    return read(store);
  } finally {
    store.close();
  }
}

type Stage = (action: string) => void;

async function discover(
  repo: string,
  local: ReturnType<typeof savedSettings>,
  stage: Stage,
  say: (s: string) => void,
  expectedId = local.saved?.githubId,
) {
  stage("Check the private .env file and GitHub App key on this host.");
  if (existsSync(".env")) privateFile(".env");
  const env = workerSettings();
  const { id, path, token, api } = env;
  const deployment = env.deployment || local.deployment;
  const { saved } = local;
  say("2/5 GitHub · " + repo);
  if (!id || !path)
    throw new Stop(
      [
        "GitHub · Create or reuse a GitHub App under the repository owner’s Developer settings.",
        "Grant Contents read for fetching source. Install the App on " +
          repo +
          " only, or add it to the existing installation.",
        "Generate a private key and keep it outside both checkouts, readable only by you.",
        "In a private editor, set GH_APP_ID and GH_APP_PRIVATE_KEY_PATH in the worker .env (owner only). Rerun setup.",
        "See docs/setup.md#github-access",
      ].join("\n"),
    );
  stage(
    "GitHub · Check GH_APP_PRIVATE_KEY_PATH points to a readable private key outside the worker checkout and retry.",
  );
  privateFile(path);
  if (!relative(realpathSync("."), realpathSync(path)).startsWith(".." + sep))
    throw new Stop(
      "Move the GitHub App key outside the worker checkout and update GH_APP_PRIVATE_KEY_PATH.",
    );
  stage(
    "GitHub installation · Ask the App owner to check the signing key and installation on " +
      repo +
      ".",
  );
  const app = await appFor(repo, expectedId, env);
  if (saved && app.bot !== saved.bot) throw new Stop(changed);
  if (app.missing.inspect.length)
    throw new Stop(
      "GitHub · Ask the installation owner to grant Contents read on " +
        repo +
        ".",
    );
  stage(
    "GitHub · Check the exact repository name and the App’s Contents read access on " +
      repo +
      ".",
  );
  const protectedValues: string[] = [];
  let access = await app.access("inspect", protectedValues);
  const { githubId, branch } = await repositoryInfo(
    repo,
    githubRequest(access),
  );
  if (expectedId && expectedId !== githubId) throw new Stop(changed);
  if (!expectedId) {
    const pinned = await appFor(repo, githubId, env);
    if (pinned.bot !== app.bot) throw new Stop(changed);
    access = await pinned.access("inspect", protectedValues);
  }
  const request = githubRequest(access);
  const get = (suffix: string) => request("GET", "repos/" + repo + suffix);
  const tip = await branchTip(get, branch);
  if (saved && (branch !== saved.branch || deployment !== saved.deployment))
    throw new Stop(changed);
  say("3/5 Semgrep · checking project, scans and findings");
  if (!deployment || !token || !api) {
    const help = [
      "Semgrep · Ask the deployment owner for the missing settings.",
    ];
    if (!deployment)
      help.push("Set SEMGREP_DEPLOYMENT_ID to the numeric ID from Settings.");
    if (!token)
      help.push(
        "Set SEMGREP_APP_TOKEN to a Pro-enabled scanner token from Settings → Tokens.",
        "Add SEMGREP_API_TOKEN only if the scanner credential lacks the required Web API reads.",
      );
    help.push(
      "Use the private worker .env and retry. See docs/setup.md#semgrep-access",
    );
    throw new Stop(help.join("\n"));
  }
  protectedValues.push(token, api);
  stage(
    "Semgrep project · Ask the deployment owner to check API access and one active project with the matching primary branch.",
  );
  const readSemgrep = semgrepRequest(api);
  const project = await findProject(deployment, repo, branch, readSemgrep);
  if (
    saved &&
    (saved.project !== project.project || saved.branchId !== project.branchId)
  )
    throw new Stop(changed);
  const config =
    saved ??
    connectionDefaults({ repo, githubId, branch, ...project, bot: app.bot });
  const sem = client(config, api, readSemgrep);
  stage(
    "Semgrep scans · Ask the deployment owner to check Code scan read access.",
  );
  const latest = pending(await sem.scans(), false, () => false)[0];
  if (!latest || latest.commit !== tip)
    throw new Stop(
      "Semgrep scans · Run a Code scan for " +
        branch +
        " at " +
        tip +
        " and retry when it completes.",
    );
  stage(
    "Semgrep findings · Read failed. Ask the deployment owner to check findings access. Use SEMGREP_API_TOKEN only if separate API access is needed.",
  );
  await sem.issues("first-page");
  stage("GitHub tree · Check access to the complete tree at " + tip + ".");
  const paths = (await repositoryFiles(get, tip, true)).map((f) => f.path);
  const selection = selectPacks(paths);
  const checkTarget = async () => {
    stage("Semgrep project · Check the current deployment and primary branch.");
    if (
      !isDeepStrictEqual(
        await findProject(project.deployment, repo, branch, readSemgrep),
        project,
      )
    )
      throw new Stop(changed);
    stage(
      "Semgrep scans · Check access to the most recent Code scan and retry setup.",
    );
    const scans = await sem.scans();
    const current = pending(scans, false, () => false)[0];
    stage("GitHub branch · Verify the default branch and retry.");
    if (
      current?.id !== latest.id ||
      current.commit !== tip ||
      (current.reportedFindingsCounts?.code ?? 0) !==
        (latest.reportedFindingsCounts?.code ?? 0) ||
      (await branchTip(get, branch)) !== tip
    )
      throw new Stop(
        "The branch or latest scan changed. Wait for a current Code scan and retry setup.",
      );
    return scans;
  };
  return {
    config,
    id,
    access,
    protectedValues,
    api,
    token,
    paths,
    selection,
    latest,
    checkTarget,
  };
}

type Preview = Awaited<ReturnType<typeof discover>>;
const cache = join(".state", "pro-rules");

function policyInputs(target: Preview, extra: string[]) {
  const files = [...new Set([...target.config.policyFiles, ...extra])].map(
    (path) => {
      if (
        !safePath(path) ||
        sensitive.test(path) ||
        target.protectedValues.some((key) => path.includes(key))
      )
        throw new Stop(
          "Rules · Use a safe relative path to a trusted policy file.",
        );
      try {
        const rules = policyRules(path);
        return { path, rules, hash: digest(JSON.stringify(rules)) };
      } catch {
        throw new Stop(
          "Rules · Supply a valid policy file at " + path + " and retry.",
        );
      }
    },
  );
  const packs = target.selection.packs.map((name) => {
    const path = packPath(cache, name);
    return {
      name,
      hash: existsSync(path) ? digest(readFileSync(path)) : undefined,
    };
  });
  return {
    files,
    packs,
    snapshot: () =>
      snapshot(
        target.paths,
        cache,
        files.flatMap((f) => f.rules),
      ),
  };
}

async function prepare(
  target: Preview,
  inputs: ReturnType<typeof policyInputs>,
  stage: Stage,
) {
  stage("Scanner · Check Docker access to the pinned Semgrep image and retry.");
  const present = () => available("docker", "image", "inspect", semgrepImage);
  if (!present()) {
    execFileSync("docker", ["pull", semgrepImage], {
      env: hostEnv,
      stdio: "ignore",
      timeout: remaining(180000),
      killSignal: "SIGKILL",
    });
    if (!present()) throw Error("Image unavailable");
  }
  await preparePacks(cache, target.selection.packs, target.token, {
    progress: (name) =>
      stage("Rules · Check network and Pro access to " + name + " and retry."),
  });
  stage(
    "Rules · Check the pinned packs and custom policies for invalid or conflicting rules.",
  );
  for (const { name, hash } of inputs.packs) {
    if (hash && digest(readFileSync(packPath(cache, name))) !== hash)
      throw new Stop(
        "Rules changed during preparation. Review the pins and retry.",
      );
  }
  return inputs.snapshot();
}

function summary(target: Preview, result: Inspection, previous = false) {
  return [
    (previous ? "Previous inspection" : "Inspection saved") +
      " · " +
      target.config.repo +
      " · " +
      result.branch +
      " · " +
      result.commit,
    "Scan " + target.latest.id + " · rule digest " + result.digest,
    result.issues +
      " upstream issues read on the primary branch · " +
      result.reproduced +
      " reproduced · " +
      result.skipped +
      " skipped",
    "Repairs remain disabled. Optional verification steps · docs/setup.md#rollout",
  ].join("\n");
}

function prior(store: Store | undefined, target: Preview) {
  const { config, latest } = target;
  const ledger = store?.ledger(config);
  if (!ledger?.seen(latest.id)) return;
  const result = ledger.inspection(latest.id);
  if (
    !result ||
    result.commit !== latest.commit ||
    result.githubId !== config.githubId ||
    result.deployment !== config.deployment ||
    result.project !== config.project ||
    result.branch !== config.branch ||
    result.branchId !== config.branchId
  )
    throw new Stop(
      "Completion unknown. History contains this scan without matching proof. Run a new Code scan and retry setup.",
    );
  return result;
}

function previousSummary(
  target: Preview,
  result: Inspection,
  inputs: ReturnType<typeof policyInputs>,
) {
  const previous = summary(target, result, true);
  let current;
  try {
    current = inputs.snapshot();
  } catch {
    throw new Stop(
      previous +
        "\nCurrent rules are unavailable. Restore the required packs and policy files before retrying.",
    );
  }
  if (current.digest !== result.digest)
    throw new Stop(
      previous +
        "\nRules changed. Supply the original policy files or run a new Code scan to inspect with these rules.",
    );
  return previous;
}

export async function setup(
  repo: string,
  ask: (question: string, final?: boolean) => Promise<string>,
  say: (s: string) => void,
) {
  let step = "Check the local registry with npm run status.";
  const stage: Stage = (action) => {
    step = action;
  };
  try {
    say("1/5 Environment · trusted worker");
    if (!repository.safeParse(repo).success || sensitive.test(repo))
      throw new Stop("Use the exact GitHub repository name, owner/repo.");
    const [major, minor] = process.versions.node.split(".").map(Number);
    if (major < 24 || (major === 24 && minor < 14))
      throw new Stop(
        "Install Node.js 24.14 or later with npm. See README.md#quickstart.",
      );
    const local = readRegistry((store) => savedSettings(store, repo));
    if (!available("git", "--version"))
      throw new Stop("Environment · Install Git on the worker and retry.");
    if (!available("docker", "version"))
      throw new Stop(
        "Environment · Install Docker and start its daemon, then retry.",
      );
    const preview = await discover(repo, local, stage, say);
    const { config, latest, selection } = preview;
    say(
      [
        repo + " · " + config.branch + " · " + latest.commit,
        "Scan " +
          latest.id +
          " · deployment " +
          config.deployment +
          " · project " +
          config.project,
        "Languages · " + (selection.languages.join(", ") || "none detected"),
        "Rules · " + selection.packs.join(", "),
      ].join("\n"),
    );
    stage("Rules · Check the local cache and required policy files.");
    say("Saved policy files · " + (config.policyFiles.join(", ") || "none"));
    const files = (
      await ask(
        "Additional required policy files, comma-separated (this run only, supply again on retry). Enter for none: ",
      )
    ).trim();
    const extra = files ? files.split(",").map((s) => s.trim()) : [];
    const inputs = policyInputs(preview, extra);
    const recheck = (store?: Store) => {
      stage("Connection · Check the saved settings with npm run status.");
      const current = savedSettings(store, repo);
      if (!isDeepStrictEqual(current, local)) throw new Stop(changed);
      return current;
    };
    const previous = readRegistry((store) => {
      recheck(store);
      return prior(store, preview);
    });
    if (previous) {
      say(previousSummary(preview, previous, inputs));
      return true;
    }
    for (const { name, hash } of inputs.packs)
      say("  " + name + " · " + (hash ?? "download required"));
    for (const { path, hash } of inputs.files) say("  " + path + " · " + hash);
    say(
      "Save " +
        (local.saved
          ? "the result"
          : "a new unscheduled connection and result") +
        " locally. Prepare the pinned scanner and inspect once. No repairs.",
    );
    if (
      (await ask("Continue? Type yes to confirm [no]: ", true)).trim() !== "yes"
    )
      throw new Stop("Cancelled. Run setup again when ready.");
    stage("Worker · Check local state and permissions before retrying.");
    const store = new Store();
    try {
      const outcome = await within(config.runMinutes * 60000, async () => {
        const current = recheck(store);
        const active = await discover(
          repo,
          current,
          stage,
          () => {},
          config.githubId,
        );
        stage("Rules · Check the local cache and required policy files.");
        const confirmed = policyInputs(active, extra);
        if (
          !isDeepStrictEqual(active.config, config) ||
          active.id !== preview.id ||
          active.latest.id !== latest.id ||
          active.latest.commit !== latest.commit ||
          !isDeepStrictEqual(active.selection, selection) ||
          !isDeepStrictEqual(confirmed.files, inputs.files) ||
          inputs.packs.some(
            ({ hash }, i) => hash && confirmed.packs[i]?.hash !== hash,
          )
        )
          throw new Stop(
            "Target or policy changed. Review a fresh preview and retry.",
          );
        stage(
          "Connection · Check the worker registry and any required legacy migration.",
        );
        const completedDuringPrompt = prior(store, active);
        if (completedDuringPrompt)
          return previousSummary(active, completedDuringPrompt, confirmed);
        if (!isDeepStrictEqual(confirmed.packs, inputs.packs))
          throw new Stop(
            "Cached rules changed. Review a fresh preview and retry.",
          );
        if (!current.saved) store.configure(config);
        say("4/5 Scanner · preparing pinned image and rules");
        const rules = await prepare(active, confirmed, stage);
        say("5/5 Inspection · running a full local Semgrep Pro scan");
        const result = await inspectOnce(store, { ...active, rules, stage });
        return summary(active, result);
      });
      say(outcome);
      return true;
    } finally {
      store.close();
    }
  } catch (error) {
    if (error instanceof RepositoryTimeout)
      step = "Worker timed out. Rerun setup to check saved progress.";
    else if (error instanceof Stop) step = error.message;
    else if (error instanceof UnsupportedEntry)
      step =
        "GitHub tree · Symlinks and submodules are unsupported. Select a repository with regular UTF-8 files.";
    else if (
      error instanceof Error &&
      /database is locked|Another worker is running/.test(error.message)
    )
      step = busy;
    say("Setup stopped. " + step);
    return false;
  }
}

export async function run(
  args: string[],
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
) {
  const say = (text: string) => {
    output.write(text + "\n");
  };
  if (
    args.length > 1 ||
    !(
      "isTTY" in input &&
      input.isTTY === true &&
      "isTTY" in output &&
      output.isTTY === true
    )
  ) {
    say(
      "Start setup in an interactive terminal with npm run setup or npm run setup -- owner/repo.",
    );
    return false;
  }
  const controller = new AbortController();
  const cancel = () => controller.abort();
  const prompts = createInterface({
    input,
    output,
    terminal: true,
    historySize: 0,
  });
  prompts.once("SIGINT", cancel);
  prompts.once("close", cancel);
  prompts.on("error", cancel);
  const ask = async (question: string, final = false) => {
    try {
      const answer = await prompts.question(question, {
        signal: controller.signal,
      });
      controller.signal.throwIfAborted();
      if (final) prompts.close();
      return answer;
    } catch {
      throw new Stop("Cancelled. Rerun setup to continue.");
    }
  };
  try {
    say(
      "Guided inspection · one GitHub repository\nUse the trusted worker checkout. Existing credentials and settings are reused. Never paste credentials here.",
    );
    const repo = args[0] ?? (await ask("Repository (owner/repo): ")).trim();
    return await setup(repo, ask, say);
  } catch {
    say("Setup cancelled. Rerun setup to continue.");
    return false;
  } finally {
    prompts.close();
  }
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.umask(0o077);
  if (!(await run(process.argv.slice(2)))) process.exitCode = 1;
}
