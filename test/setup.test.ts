import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { expect, it, onTestFinished, vi } from "vitest";

import { settings } from "../src/config.js";
import { setup, run as terminal } from "../src/setup.js";
import { Store, directory, Ledger } from "../src/state.js";
import { Archive } from "../src/archive.js";
import * as docker from "../src/container.js";
import * as model from "../src/model.js";
import { run as manual } from "../src/worker.js";

vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  return { ...fs, writeFileSync: vi.fn(fs.writeFileSync) };
});

vi.mock("node:child_process", async (original) => ({
  ...(await original<typeof import("node:child_process")>()),
  execFileSync: vi.fn(),
}));

const existing = settings.parse(
  JSON.parse(readFileSync("docs/worker.example.json", "utf8")),
);
const pem = generateKeyPairSync("rsa", {
  modulusLength: 2048,
}).privateKey.export({ type: "pkcs8", format: "pem" });
const repo = "example/second";
const db = ".state/remediation.sqlite";
function fixture() {
  const mask = process.umask();
  const root = process.cwd();
  const dir = mkdtempSync(join(tmpdir(), "setup-"));
  const key = join(dir, "app.pem");
  writeFileSync(key, pem, { mode: 0o600 });
  mkdirSync(join(dir, "worker"));
  process.chdir(join(dir, "worker"));
  const env = [
    "GH_APP_ID=17",
    "GH_APP_PRIVATE_KEY_PATH=" + key,
    "SEMGREP_DEPLOYMENT_ID=100",
    "SEMGREP_APP_TOKEN=private-pro",
    "SEMGREP_API_TOKEN=private-api",
  ].join("\n");
  for (const entry of env.split("\n"))
    vi.stubEnv(entry.split("=")[0], undefined);
  writeFileSync(".env", env, { mode: 0o600 });
  const host = vi.mocked(execFileSync);
  host.mockReset();
  onTestFinished(() => {
    process.umask(mask);
    process.chdir(root);
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    rmSync(dir, { recursive: true, force: true });
  });
  const state = {
    tip: "a".repeat(40),
    commit: "a".repeat(40),
    scan: "s",
    mode: "100644",
    failPage: false,
    reported: 0,
    issues: [] as unknown[],
    older: false,
    truncated: false,
    deny: "",
    duplicate: false,
    owner: 123,
    branch: "main",
  };
  const grants: {
    permissions: object;
    repository_ids?: number[];
    repositories?: string[];
  }[] = [];
  const http = vi.fn(async (url: string, opts: RequestInit) => {
    const path = new URL(url).pathname;
    if (state.deny && path.endsWith(state.deny))
      return new Response("private-denied", { status: 403 });
    const json = Response.json;
    if (path.endsWith("/installation"))
      return json({
        id: 42,
        app_slug: "helper",
        suspended_at: null,
        permissions: {
          contents: "write",
          actions: "read",
          pull_requests: "write",
        },
      });
    if (path.endsWith("/access_tokens")) {
      const request = JSON.parse(String(opts.body));
      grants.push(request);
      return json({
        token: "private-install-" + grants.length,
        expires_at: new Date(Date.now() + 3600000).toISOString(),
        repositories: [{ id: state.owner, full_name: repo }],
        permissions: request.permissions,
      });
    }
    if (path === "/repos/" + repo)
      return json({
        id: state.owner,
        full_name: repo,
        default_branch: state.branch,
      });
    if (path.endsWith("/git/ref/heads/main"))
      return json({ object: { sha: state.tip } });
    if (path.endsWith("/git/trees/" + state.tip))
      return json({
        truncated: state.truncated,
        tree: [
          { type: "tree", path: "src", mode: "040000", sha: state.tip },
          {
            type: state.mode === "160000" ? "commit" : "blob",
            path: "src/app.ts",
            mode: state.mode,
            sha: state.tip,
          },
        ],
      });
    if (
      path.startsWith("/c/p/") &&
      new Headers(opts.headers).get("authorization") === "Bearer private-pro"
    )
      return json({
        rules: [
          {
            id: path.slice(5),
            metadata: { category: "security", subcategory: ["vuln"] },
          },
        ],
      });
    if (new Headers(opts.headers).get("authorization") !== "Bearer private-api")
      throw Error("wrong API token");
    if (path.endsWith("/deployments/100/projects/list")) {
      const project = {
        name: repo,
        id: 201,
        primaryBranchId: 301,
        scmType: "SCM_TYPE_GITHUB",
        isSemgrepArchived: false,
        isScmArchived: false,
      };
      return json({
        projects: state.duplicate ? [project, project] : [project],
      });
    }
    if (path.endsWith("/201/branches/301"))
      return json({ branch: { id: 301, name: "main" } });
    if (path.endsWith("/201/scans/list"))
      return json({
        scans: state.scan
          ? [
              {
                id: state.scan,
                projectId: "201",
                deploymentId: "100",
                branchId: "301",
                commit: state.commit,
                reportedFindingsCounts: { code: state.reported },
                isFullScan: false,
                status: "SCAN_STATUS_COMPLETED",
                completeTime: "2026-01-01T00:00:00Z",
                enabledProducts: ["PRODUCT_SAST"],
              },
              ...(state.older
                ? [
                    {
                      id: "older",
                      projectId: "201",
                      deploymentId: "100",
                      branchId: "301",
                      commit: state.commit,
                      isFullScan: true,
                      status: "SCAN_STATUS_COMPLETED",
                      completeTime: "2025-01-01T00:00:00Z",
                      enabledProducts: ["PRODUCT_SAST"],
                    },
                  ]
                : []),
            ]
          : [],
      });
    if (path.endsWith("/issues")) {
      const { cursor } = JSON.parse(String(opts.body));
      if (cursor)
        return state.failPage
          ? new Response(null, { status: 503 })
          : json({ issues: state.issues.slice(6) });
      return json({
        issues: state.issues.slice(0, 6),
        cursor: state.failPage || state.issues.length > 6 ? "next" : undefined,
      });
    }
    throw Error("Unexpected request");
  });
  vi.stubGlobal("fetch", http);
  const fetchGit = vi
    .spyOn(Archive.prototype, "fetch")
    .mockImplementation(() => {});
  const scan = vi
    .spyOn(docker, "container")
    .mockRejectedValue(Error("unexpected scanner"));
  const createModel = vi.spyOn(model, "createModel").mockImplementation(() => {
    throw Error("Unexpected model");
  });
  const messages: string[] = [];
  const ask = vi.fn(async (_question: string) => "");
  const run = () => setup(repo, ask, (s) => messages.push(s));
  return {
    key,
    env,
    host,
    http,
    grants,
    fetchGit,
    scan,
    createModel,
    state,
    ask,
    run,
    output: () => messages.join("\n"),
  };
}

it("previews a second repository with the worker's existing credentials and deployment", async () => {
  const f = fixture();
  const store = new Store();
  store.configure({ ...existing, scheduled: true });
  store.close();
  writeFileSync(".env", f.env.replace("SEMGREP_DEPLOYMENT_ID=100", ""));
  expect(await f.run()).toBe(false);
  expect(f.output()).toContain(repo);
  expect(f.output()).toContain(f.state.tip);
  expect(f.output()).toContain("p/typescript");
  expect(f.output()).not.toMatch(/private-|BEGIN PRIVATE KEY/);
  expect(
    f.grants.every(
      (g) => JSON.stringify(g.permissions) === '{"contents":"read"}',
    ),
  ).toBe(true);
  expect(f.grants.at(-1)?.repository_ids).toEqual([123]);
  const reopened = new Store();
  try {
    expect(reopened.repositoryIds()).toEqual([existing.repo]);
    expect(reopened.repository(existing.repo)).toEqual({
      ...existing,
      scheduled: true,
    });
  } finally {
    reopened.close();
  }
});

it.each(["120000", "160000"])(
  "stops before setup for unsupported entries with mode %s",
  async (mode) => {
    const f = fixture();
    f.state.mode = mode;
    expect(await f.run()).toBe(false);
    expect(f.output()).toMatch(/symlink|submodule/i);
    expect(existsSync(".state")).toBe(false);
  },
);
it.each(["/installation", "/issues"])(
  "identifies failed access at %s without disclosing or misdiagnosing it",
  async (path) => {
    const f = fixture();
    f.state.deny = path;
    expect(await f.run()).toBe(false);
    expect(f.output()).toMatch(
      path === "/installation" ? /installation/i : /findings/i,
    );
    expect(f.output()).not.toMatch(/private-|invalid token/i);
    expect(f.output().split("\n").at(-1)).toMatch(
      path === "/installation" ? /installation.*owner/i : /findings.*owner/i,
    );
    expect(existsSync(".state")).toBe(false);
  },
);
it.each(["stale", "missing", "ambiguous", "truncated", "key"])(
  "blocks %s before confirmation",
  async (kind) => {
    const f = fixture();
    if (kind === "stale") f.state.commit = "b".repeat(40);
    if (kind === "missing") f.state.scan = "";
    if (kind === "ambiguous") f.state.duplicate = true;
    if (kind === "truncated") f.state.truncated = true;
    if (kind === "key") chmodSync(f.key, 0o644);
    expect(await f.run()).toBe(false);
    if (kind === "stale" || kind === "missing")
      expect(f.output()).toContain(f.state.tip);
    if (kind === "key") expect(f.http).not.toHaveBeenCalled();
    expect(f.ask).not.toHaveBeenCalled();
    expect(existsSync(db)).toBe(false);
  },
);

it("leaves a fresh worker untouched when the preview is declined", async () => {
  const f = fixture();
  f.ask.mockResolvedValueOnce("").mockResolvedValueOnce("no");
  expect(await f.run()).toBe(false);
  expect(f.ask).toHaveBeenCalledTimes(2);
  expect(existsSync(".state")).toBe(false);
  expect(f.http.mock.calls.some(([url]) => url.includes("/c/p/"))).toBe(false);
});
it("resumes only missing packs in the active cache after an interruption", async () => {
  const f = inspection();
  vi.stubEnv("RULES_DIR", "different");
  f.ask.mockResolvedValueOnce("").mockResolvedValueOnce("yes");
  f.state.deny = "/c/p/typescript";
  expect(await f.run()).toBe(false);
  expect(existsSync(".state/pro-rules/default.json")).toBe(true);
  expect(f.output().split("\n").at(-1)).toMatch(/typescript.*retry/);
  expect(existsSync("different")).toBe(false);
  f.state.deny = "";
  f.ask.mockResolvedValueOnce("").mockResolvedValueOnce("yes");
  f.http.mockClear();
  expect(await f.run(), f.output()).toBe(true);
  expect(f.output()).toContain("Inspection saved");
  expect(f.scan).toHaveBeenCalledOnce();
  expect(
    f.http.mock.calls
      .filter(([url]) => url.includes("/c/p/"))
      .map(([url]) => url),
  ).toEqual(["https://semgrep.dev/c/p/typescript"]);
  expect(
    f.host.mock.calls.some(
      ([, args]) => Array.isArray(args) && args[0] === "pull",
    ),
  ).toBe(false);
});
it("blocks missing and changed custom rules before preparing", async () => {
  const f = fixture();
  f.ask.mockResolvedValueOnce("policy.yml");
  expect(await f.run()).toBe(false);
  expect(f.output()).toContain("policy.yml");
  writeFileSync("policy.yml", "rules: [{id: custom}]");
  f.ask.mockResolvedValueOnce("policy.yml").mockImplementationOnce(async () => {
    writeFileSync("policy.yml", "rules: [{id: changed}]");
    return "yes";
  });
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/changed/i);
  expect(existsSync(".state/pro-rules")).toBe(false);
});
it("stops if pulling the pinned scanner fails", async () => {
  const f = fixture();
  f.ask.mockResolvedValueOnce("").mockResolvedValueOnce("yes");
  f.host.mockImplementation((_, args) => {
    if (Array.isArray(args) && ["image", "pull"].includes(args[0]))
      throw Error("private-docker");
    return Buffer.alloc(0);
  });
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/pinned.*image/i);
  expect(f.output()).not.toContain("private-docker");
  expect(existsSync(".state/pro-rules")).toBe(false);
});

function inspection() {
  const f = fixture();
  const file = "src/app.ts";
  const lines = Array.from({ length: 11 }, (_, i) => "call(" + i + ")");
  const git = new Archive(directory({ repo, mode: "inspect" }));
  f.state.commit = f.state.tip = git.commit({ [file]: lines.join("\n") });
  const report = {
    version: "1",
    engine_requested: "PRO",
    errors: [],
    skipped_rules: [],
    paths: { scanned: [file] },
    results: [] as unknown[],
  };
  f.scan.mockImplementation(async () => ({
    status: 0,
    stdout: JSON.stringify(report),
    stderr: "",
  }));
  const confirm = (extra = "") =>
    f.ask.mockResolvedValueOnce(extra).mockResolvedValueOnce("yes");
  return { ...f, lines, file, report, confirm };
}
function register(scheduled = false) {
  const store = new Store();
  try {
    store.configure({
      ...existing,
      repo,
      githubId: 123,
      bot: "helper[bot]",
      project: "201",
      branchId: "301",
      scheduled,
      components: [],
    });
  } finally {
    store.close();
  }
}

it("inspects only the second repository and recovers the same saved counts and policy on retry", async () => {
  const f = inspection();
  const first = {
    ...existing,
    scheduled: true,
    mode: "verify" as const,
    checksApproved: true,
    sourceApproved: true,
  };
  const store = new Store();
  store.configure(first);
  store.close();
  const sharedEnv = f.env.replace("SEMGREP_DEPLOYMENT_ID=100", "");
  writeFileSync(".env", sharedEnv);
  writeFileSync("policy.yml", "rules: [{id: custom}]");
  f.state.older = true;
  f.confirm("policy.yml");
  const ok = await f.run();
  expect(ok, f.output()).toBe(true);
  expect(readFileSync(".env", "utf8")).toBe(sharedEnv);
  expect(f.output()).toMatch(/0 upstream.*0 reproduced.*0 skipped/);
  expect(f.output()).toMatch(/repairs (remain )?disabled/i);
  expect(f.output()).not.toMatch(/private-/);
  expect(f.createModel).not.toHaveBeenCalled();
  expect(f.fetchGit).toHaveBeenCalledWith(
    repo,
    f.state.tip,
    expect.stringMatching(/^private-install/),
  );
  expect(f.scan).toHaveBeenCalledOnce();
  expect(f.scan.mock.calls[0][0]).toBe(docker.semgrepImage);
  expect(f.scan.mock.calls[0][4]?.["rules.json"]).toContain("custom");
  expect(
    f.grants.every(
      (g) => JSON.stringify(g.permissions) === '{"contents":"read"}',
    ),
  ).toBe(true);
  const saved = new Store();
  try {
    expect(saved.repository(existing.repo)).toEqual(first);
    const second = saved.repository(repo)!;
    expect(second).toMatchObject({
      mode: "inspect",
      githubId: 123,
      scheduled: false,
      components: [],
      sourceApproved: false,
      checksApproved: false,
      policyFiles: [],
      project: "201",
    });
    expect(saved.ledger(second).seen("older")).toBe(true);
    expect(saved.ledger(second).inspection("older")).toBeUndefined();
    expect(saved.ledger(second).inspection("s")).toMatchObject({
      commit: f.state.tip,
      issues: 0,
      reproduced: 0,
      skipped: 0,
    });
  } finally {
    saved.close();
  }
  f.ask.mockResolvedValueOnce("policy.yml");
  expect(await f.run()).toBe(true);
  expect(f.output()).toMatch(/previous|earlier/i);
  expect(f.ask).toHaveBeenCalledTimes(3);
  await manual(repo);
  expect(f.scan).toHaveBeenCalledOnce();
});

it("counts uniquely linked occurrences and actual skips, ignoring unrelated hits", async () => {
  const f = inspection();
  f.confirm();
  f.report.results = f.lines.map((_, n) => ({
    check_id: "typescript",
    path: f.file,
    start: { line: n + 1, col: 1 },
    end: { line: n + 1, col: 8 },
  }));
  f.state.issues = Array.from({ length: 12 }, (_, n) => {
    const line = Math.min(10, n + 1);
    return {
      issue: {
        id: String(n),
        status: n === 11 ? "IGNORED" : "ISSUE_STATUS_OPEN",
        ref: "main",
        issueType: "ISSUE_TYPE_SAST",
        triageState: "FINDING_TRIAGE_STATE_UNTRIAGED",
        repository: { id: "201", name: repo },
        lastSeenScan: { id: "s" },
        rulePath: "typescript",
        filePath: f.file,
        line,
        endLine: line,
        codeSnippet: f.lines[line - 1],
      },
    };
  });
  expect(await f.run(), f.output()).toBe(true);
  expect(f.output()).toMatch(/12 upstream.*9 reproduced.*3 skipped/);
  expect(
    f.http.mock.calls.filter(
      ([url, opts]) =>
        url.endsWith("/issues") && JSON.parse(String(opts.body)).cursor,
    ),
  ).toHaveLength(1);
  const store = new Store();
  try {
    const ledger = store.ledger(store.repository(repo)!);
    expect(ledger.inspection("s")).toMatchObject({
      issues: 12,
      reproduced: 9,
      skipped: 3,
    });
    expect(ledger.skipped("s")).toHaveLength(3);
    expect(ledger.jobs()).toEqual([]);
  } finally {
    store.close();
  }
  f.state.issues = [];
  const retry = interactive([repo, ""]);
  expect(await retry.run()).toBe(true);
  expect(retry.transcript()).toMatch(
    /Previous inspection[\s\S]*12 upstream.*9 reproduced.*3 skipped/,
  );
  expect(f.scan).toHaveBeenCalledOnce();
});

it.each(["scheduled", "busy", "changed", "seen", "app", "identity"])(
  "rechecks %s while confirmation holds no lock",
  async (kind) => {
    const f = fixture();
    register();
    let lock: Store | undefined;
    f.ask.mockResolvedValueOnce("").mockImplementationOnce(async () => {
      const store = new Store();
      const c = store.repository(repo)!;
      if (kind === "busy") lock = store;
      else {
        if (kind === "scheduled") store.configure({ ...c, scheduled: true });
        if (kind === "seen") store.ledger(c).ingest("s", []);
        if (kind === "changed") f.state.scan = "replacement";
        if (kind === "app") vi.stubEnv("GH_APP_ID", "88");
        if (kind === "identity") f.state.owner++;
        store.close();
      }
      return "yes";
    });
    try {
      expect(await f.run()).toBe(false);
      expect(f.output()).toMatch(
        kind === "busy"
          ? /busy/i
          : kind === "seen"
            ? /unknown/i
            : kind === "scheduled"
              ? /unscheduled/i
              : kind === "identity"
                ? /GitHub/
                : /changed/i,
      );
      expect(existsSync(".state/pro-rules")).toBe(false);
      expect(f.scan).not.toHaveBeenCalled();
    } finally {
      lock?.close();
    }
  },
);

it.each(["coverage", "tip", "scan", "updated count", "save"])(
  "does not consume a scan on %s failure",
  async (kind) => {
    const f = inspection();
    f.confirm();
    if (kind === "coverage") f.report.paths.scanned = [];
    if (kind === "save")
      vi.spyOn(Ledger.prototype, "ingest").mockImplementation(() => {
        throw Error("private-disk");
      });
    f.scan.mockImplementationOnce(async () => {
      if (kind === "tip") f.state.tip = "b".repeat(40);
      if (kind === "scan") f.state.scan = "next";
      if (kind === "updated count") f.state.reported = 2;
      return { status: 0, stdout: JSON.stringify(f.report), stderr: "" };
    });
    expect(await f.run()).toBe(false);
    expect(f.scan).toHaveBeenCalledOnce();
    expect(f.output()).not.toMatch(/private-|0 reproduced/);
    if (kind === "save") expect(f.output()).toMatch(/saving|save failed/i);
    const store = new Store();
    try {
      expect(store.ledger(store.repository(repo)!).seen("s")).toBe(false);
    } finally {
      store.close();
    }
  },
);

function interactive(answers: string[], tty = true) {
  const input = Object.assign(new PassThrough(), { isTTY: tty });
  const output = Object.assign(new PassThrough(), { isTTY: tty });
  let transcript = "";
  output.on("data", (chunk) => {
    const text = chunk.toString();
    transcript += text;
    if (
      text.includes("owner/repo") ||
      text.includes("Additional required") ||
      text.includes("Type yes")
    ) {
      const next = answers.shift();
      setImmediate(() =>
        next === undefined ? input.end() : input.write(next + "\n"),
      );
    }
  });
  return {
    input,
    transcript: () => transcript,
    run: () => terminal([], input, output),
  };
}
it("guides an interactive first inspection and cancels on EOF, interrupt or piped input", async () => {
  const f = inspection();
  for (const args of [[], [repo, ""], [repo, "", "\u0003"]]) {
    const session = interactive(args);
    expect(await session.run()).toBe(false);
    expect(existsSync(db)).toBe(false);
  }
  expect(await interactive([repo, "", "yes"], false).run()).toBe(false);
  expect(f.scan).not.toHaveBeenCalled();
  const session = interactive([repo, "", "yes"]);
  expect(await session.run(), session.transcript()).toBe(true);
  expect(session.transcript()).toContain("Inspection saved");
  expect(session.transcript()).not.toMatch(/private-|BEGIN PRIVATE KEY/);
  expect(f.scan).toHaveBeenCalledOnce();
});

it("walks a fresh host through App installation without collecting credentials", async () => {
  const f = fixture();
  writeFileSync(".env", "");
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/create or reuse/i);
  expect(f.output()).toMatch(/Contents.*read/i);
  expect(f.output()).toMatch(/GH_APP_ID/);
  expect(f.ask).not.toHaveBeenCalled();
  expect(f.http).not.toHaveBeenCalled();
});
it("explains how to obtain Pro access without requiring an extra API token", async () => {
  const f = fixture();
  writeFileSync(".env", f.env.split("\n").slice(0, 2).join("\n"));
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/Settings.*Tokens/);
  expect(f.output()).toMatch(/SEMGREP_API_TOKEN.*only/i);
  expect(f.ask).not.toHaveBeenCalled();
});
it("does not guess between saved deployments or copy a repository's policy", async () => {
  const f = fixture();
  const store = new Store();
  store.configure(existing);
  store.configure({
    ...existing,
    repo: "another/project",
    githubId: 998,
    deployment: "444",
  });
  store.close();
  writeFileSync(".env", f.env.replace("SEMGREP_DEPLOYMENT_ID=100", ""));
  expect(await f.run()).toBe(false);
  expect(f.output()).toContain("SEMGREP_DEPLOYMENT_ID");
  expect(f.ask).not.toHaveBeenCalled();
});
it("refuses active, unpinned and differently spelled saved connections before contacting services", async () => {
  const f = fixture();
  for (const change of [
    { githubId: undefined },
    { scheduled: true },
    { mode: "verify" as const, checksApproved: true, sourceApproved: true },
    {
      mode: "publish" as const,
      checksApproved: true,
      sourceApproved: true,
      isolatedCI: true,
      protectedHandoff: true,
      draftChecks: [],
    },
  ]) {
    const store = new Store();
    store.configure({ ...existing, repo, ...change });
    store.close();
    expect(await f.run()).toBe(false);
  }
  expect(await setup(repo.toUpperCase(), f.ask, () => {})).toBe(false);
  expect(f.http).not.toHaveBeenCalled();
});

it("uses a single Semgrep credential when it already grants API reads", async () => {
  const f = fixture();
  writeFileSync(".env", f.env.replace("SEMGREP_API_TOKEN=private-api", ""));
  vi.stubEnv("SEMGREP_APP_TOKEN", "private-api");
  expect(await f.run()).toBe(false);
  expect(f.output()).toContain("Cancelled");
  expect(f.ask).toHaveBeenCalledTimes(2);
});

it("keeps older unseen scans pending for manual intake on an initialized connection", async () => {
  const f = inspection();
  register();
  const store = new Store();
  const saved = store.repository(repo)!;
  store.ledger(saved).ingest("history", []);
  store.close();
  f.state.older = true;
  f.confirm();
  expect(await f.run(), f.output()).toBe(true);
  expect(await f.run(), f.output()).toBe(true);
  expect(f.scan).toHaveBeenCalledOnce();
  const reopened = new Store();
  try {
    expect(reopened.ledger(saved).seen("older")).toBe(false);
  } finally {
    reopened.close();
  }
  expect(await manual(repo)).toBe(true);
  expect(f.scan).toHaveBeenCalledTimes(2);
});

it("recovers a committed inspection when the deadline expires before display", async () => {
  const f = inspection();
  f.confirm();
  let now = 0;
  vi.spyOn(performance, "now").mockImplementation(() => now);
  const ingest = Ledger.prototype.ingest;
  vi.spyOn(Ledger.prototype, "ingest").mockImplementation(function (
    this: Ledger,
    ...args
  ) {
    const committed = ingest.apply(this, args);
    now += 1800001;
    return committed;
  });
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/timed out/i);
  expect(f.output()).not.toContain("Inspection saved");
  expect(await f.run(), f.output()).toBe(true);
  expect(f.output()).toContain("Previous inspection");
  expect(f.scan).toHaveBeenCalledOnce();
});

it("refreshes only the pinned reader before saving", async () => {
  const f = inspection();
  vi.useFakeTimers({ toFake: ["Date"] });
  f.confirm();
  let issued = 0;
  f.scan.mockImplementationOnce(async () => {
    issued = f.grants.length;
    vi.setSystemTime(Date.now() + 3600000);
    return { status: 0, stdout: JSON.stringify(f.report), stderr: "" };
  });
  expect(await f.run(), f.output()).toBe(true);
  expect(f.grants.slice(issued)).toEqual([
    { repository_ids: [123], permissions: { contents: "read" } },
  ]);
});

it("leaves conflicting or corrupted rules in place and never starts Pro", async () => {
  const f = inspection();
  writeFileSync(
    "conflict.yml",
    "rules: [{id: typescript, pattern: different}]",
  );
  f.confirm("conflict.yml");
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/conflicting/);
  const pin = ".state/pro-rules/typescript.json";
  const corrupt = JSON.stringify({
    ...JSON.parse(readFileSync(pin, "utf8")),
    digest: "wrong",
  });
  writeFileSync(pin, corrupt);
  f.confirm();
  expect(await f.run()).toBe(false);
  expect(readFileSync(pin, "utf8")).toBe(corrupt);
  expect(f.scan).not.toHaveBeenCalled();
});

it("reuses another run's proof when it finishes while the operator is deciding", async () => {
  const f = inspection();
  register();
  f.state.older = true;
  f.ask.mockResolvedValueOnce("").mockImplementationOnce(async () => {
    f.confirm();
    expect(await f.run(), f.output()).toBe(true);
    return "yes";
  });
  expect(await f.run(), f.output()).toBe(true);
  expect(f.scan).toHaveBeenCalledOnce();
  expect(f.output()).toContain("Previous inspection");
});

it("rejects a new scan arriving while the image downloads before invoking Pro", async () => {
  const f = inspection();
  f.confirm();
  f.host.mockImplementation((_, args) => {
    if (Array.isArray(args) && args[0] === "image" && f.state.scan === "s")
      throw Error("image missing");
    if (Array.isArray(args) && args[0] === "pull") f.state.scan = "new";
    return Buffer.alloc(0);
  });
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/latest scan changed/);
  expect(f.scan).not.toHaveBeenCalled();
});

it("retains existing policy files and requires the original digest to confirm an earlier result", async () => {
  const f = inspection();
  register();
  const store = new Store();
  const config = {
    ...store.repository(repo)!,
    policyFiles: ["required.yml"],
    runMinutes: 12,
  };
  store.configure(config);
  store.close();
  writeFileSync("required.yml", "rules: [{id: existing}]");
  f.confirm();
  expect(await f.run(), f.output()).toBe(true);
  expect(f.scan.mock.calls[0][4]?.["rules.json"]).toContain("existing");
  writeFileSync("required.yml", "rules: [{id: replaced}]");
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/Rules changed.*new Code scan/i);
  expect(f.scan).toHaveBeenCalledOnce();
  const saved = new Store();
  try {
    expect(saved.repository(repo)).toEqual(config);
  } finally {
    saved.close();
  }
});

it("asks only for the missing deployment ID when the worker already has credentials", async () => {
  const f = fixture();
  writeFileSync(".env", f.env.replace("SEMGREP_DEPLOYMENT_ID=100", ""));
  expect(await f.run()).toBe(false);
  expect(f.output()).toContain("SEMGREP_DEPLOYMENT_ID");
  expect(f.output()).not.toContain("SEMGREP_APP_TOKEN");
  expect(f.output()).not.toContain("SEMGREP_API_TOKEN");
});

it("names the missing private key setting and never echoes its path", async () => {
  const f = fixture();
  vi.stubEnv("GH_APP_PRIVATE_KEY_PATH", "/missing/private-key-path.pem");
  expect(await f.run()).toBe(false);
  expect(f.output()).toContain("GH_APP_PRIVATE_KEY_PATH");
  expect(f.output()).not.toContain("private-key-path.pem");
  expect(f.http).not.toHaveBeenCalled();
});

it("never treats a manual scan with a missing issue list as proof of zero findings", async () => {
  const f = inspection();
  f.state.reported = 2;
  f.confirm();
  expect(await f.run()).toBe(false);
  expect(f.scan).not.toHaveBeenCalled();
  expect(await manual(repo)).toBe(true);
  expect(f.scan).toHaveBeenCalledOnce();
  expect(await f.run()).toBe(false);
  expect(f.output()).toContain("Completion unknown");
});

it("pins access after discovery and displays the same saved digest and counts on retry", async () => {
  const f = inspection();
  const store = new Store();
  store.configure({ ...existing, policyFiles: ["first-only.yml"] });
  store.close();
  f.confirm();
  expect(await f.run(), f.output()).toBe(true);
  expect(f.grants.filter((g) => g.repositories)).toHaveLength(1);
  const result = f.output().split("Inspection saved · ")[1];
  expect(result).toMatch(
    /rule digest [0-9a-f]{64}.*\n0 upstream.*0 reproduced.*0 skipped/,
  );
  const retry = interactive([repo, ""]);
  expect(await retry.run()).toBe(true);
  expect(retry.transcript()).toContain("Previous inspection · " + result);
  expect(f.scan).toHaveBeenCalledOnce();
});

it.each(["stdin", "stdout"])(
  "requires interactive %s independently",
  async (stream) => {
    const input = Object.assign(new PassThrough(), {
      isTTY: stream !== "stdin",
    });
    const output = Object.assign(new PassThrough(), {
      isTTY: stream !== "stdout",
    });
    input.end("invalid\n");
    expect(await terminal([], input, output)).toBe(false);
    expect(output.read().toString()).toContain("interactive terminal");
  },
);

it("rechecks the saved mode before displaying a previous result after the policy prompt", async () => {
  const f = inspection();
  f.confirm();
  expect(await f.run(), f.output()).toBe(true);
  f.ask.mockImplementationOnce(async () => {
    register(true);
    return "";
  });
  const output: string[] = [];
  expect(await setup(repo, f.ask, (line) => output.push(line))).toBe(false);
  expect(output.join("\n")).toMatch(/unscheduled/);
  expect(output.join("\n")).not.toMatch(
    /Previous inspection|repairs remain disabled/i,
  );
  expect(f.scan).toHaveBeenCalledOnce();
});

it("releases terminal input after consent so Ctrl+C can interrupt the scan", async () => {
  const f = inspection();
  const session = interactive([repo, "", "yes"]);
  let released = false;
  f.scan.mockImplementationOnce(async () => {
    released = session.input.isPaused();
    return { status: 0, stdout: JSON.stringify(f.report), stderr: "" };
  });
  expect(await session.run(), session.transcript()).toBe(true);
  expect(released).toBe(true);
});

it("retries from a clean cache after the host fails partway through a pack write", async () => {
  const f = inspection();
  f.confirm();
  const fs = await vi.importActual<typeof import("node:fs")>("node:fs");
  vi.mocked(writeFileSync).mockImplementationOnce((path, _, options) => {
    fs.writeFileSync(path, "{", options);
    throw Error("disk full");
  });
  expect(await f.run()).toBe(false);
  expect(existsSync(".state/pro-rules/default.json")).toBe(false);
  f.confirm();
  expect(await f.run(), f.output()).toBe(true);
  expect(f.scan).toHaveBeenCalledOnce();
});

it("does not report success or consume a scan after a later findings page fails", async () => {
  const f = inspection();
  f.state.failPage = true;
  f.confirm();
  expect(await f.run()).toBe(false);
  expect(f.output()).toMatch(/5\/5 Inspection[\s\S]*findings read access/);
  expect(f.scan).not.toHaveBeenCalled();
  const store = new Store();
  try {
    expect(store.ledger(store.repository(repo)!).seen("s")).toBe(false);
  } finally {
    store.close();
  }
});
