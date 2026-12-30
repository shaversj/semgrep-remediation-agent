import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { expect, it, vi, onTestFinished } from "vitest";
import * as config from "../src/config.js";
import { nodeImage, semgrepImage } from "../src/container.js";
import { run } from "../src/operator.js";
import { common, digest } from "../src/rules.js";
import { Store } from "../src/state.js";
import type { Job } from "../src/state.js";

vi.mock("node:child_process", async (original) => ({
  ...(await original<typeof import("node:child_process")>()),
  execFileSync: vi.fn(),
}));

const example = config.settings.parse(
  JSON.parse(readFileSync("docs/worker.example.json", "utf8")),
);
const publish = {
  ...example,
  mode: "publish" as const,
  scheduled: true,
  sourceApproved: true,
  checksApproved: true,
  isolatedCI: true,
  protectedHandoff: true,
};
const db = ".state/remediation.sqlite";

function fixture() {
  const cwd = process.cwd();
  const dir = mkdtempSync(join(tmpdir(), "operator-"));
  process.chdir(dir);
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  const errors = vi.spyOn(console, "error").mockImplementation(() => {});
  const command = vi.mocked(execFileSync);
  command.mockReset();
  onTestFinished(() => {
    process.chdir(cwd);
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    rmSync(dir, { recursive: true, force: true });
  });
  return {
    command,
    errors,
    output: () => JSON.parse(log.mock.calls.at(-1)![0]),
  };
}
function register(...rows: config.Config[]) {
  const store = new Store();
  try {
    for (const c of rows) store.configure(c);
  } finally {
    store.close();
  }
}

it("does not bootstrap, register, or imply readiness on an empty host", async () => {
  const { output, errors } = fixture();
  expect(await run(["status"])).toBe(true);
  expect(output()).toEqual([]);
  expect(await run(["doctor"])).toBe(false);
  expect(errors.mock.calls.flat().join(" ")).toMatch(/connect/i);
  expect(existsSync(".state")).toBe(false);
});
it("shows remaining budgets by repository and mode without credentials or journal details", async () => {
  const { command, output } = fixture();
  const other = { ...example, repo: "other/service" };
  register(publish, other);
  const store = new Store();
  const job: Job = {
    id: "one",
    repo: publish.repo,
    scan: "s",
    phase: "waiting",
    pr: 7,
    attempts: 2,
    component: "service",
    base: "base",
    snapshot: "rules",
    last: "private reason",
    diagnosis: {
      cause: "private cause",
      callers: "caller",
      pattern: "pattern",
    },
    targets: [
      {
        id: "hit",
        path: "private.js",
        line: 1,
        end: 1,
        signature: "sig",
        rule: "rule",
      },
    ],
  };
  try {
    const ledger = store.ledger(publish);
    ledger.ingest("s", []);
    ledger.save(job);
    ledger.save({ ...job, id: "two", phase: "exhausted", attempts: 3 });
    ledger.save({ ...job, id: "handoff", phase: "review" });
    store
      .ledger({ ...publish, mode: "verify" })
      .save({ ...job, pr: undefined, phase: "blocked", attempts: 1 });
  } finally {
    store.close();
  }
  const before = statSync(db);
  const http = vi.fn();
  vi.stubGlobal("fetch", http);
  vi.spyOn(config, "appFor").mockRejectedValue(Error("private key"));
  expect(await run(["status"])).toBe(true);
  const rows = output();
  expect(rows).toHaveLength(3);
  expect(rows).toContainEqual(
    expect.objectContaining({
      repo: other.repo,
      mode: "inspect",
      scheduled: false,
      pending: 0,
      jobs: [],
    }),
  );
  expect(rows.find((r: config.Config) => r.mode === "publish")).toMatchObject({
    repo: publish.repo,
    active: true,
    scheduled: true,
    scans: 1,
    pending: 1,
    blocked: 0,
    exhausted: 1,
    jobs: [
      { id: "one", phase: "waiting", pr: 7, attempts: 2, remaining: 1 },
      {
        id: "two",
        phase: "exhausted",
        remaining: 0,
        guidance: { recovery: "manual" },
      },
    ],
  });
  expect(rows.find((r: config.Config) => r.mode === "verify")).toMatchObject({
    active: false,
    scheduled: false,
    pending: 0,
    blocked: 1,
    jobs: [
      {
        id: "one",
        attempts: 1,
        remaining: 2,
        guidance: { recovery: "unknown" },
      },
    ],
  });
  expect(JSON.stringify(rows)).not.toMatch(
    /private|handoff|diagnosis|checks|reviewer/,
  );
  expect(await run(["status", publish.repo, "--scan", "s"])).toBe(true);
  const inactive = output().find((row: config.Config) => row.mode === "verify");
  expect(inactive).not.toHaveProperty("scan");
  expect(await run(["status", other.repo])).toBe(true);
  expect(output()).toHaveLength(1);
  expect(config.appFor).not.toHaveBeenCalled();
  expect(command).not.toHaveBeenCalled();
  expect(http).not.toHaveBeenCalled();
  expect(statSync(db).ctimeMs).toBe(before.ctimeMs);
});
it("explains only the requested scan in the active mode and hides untrusted reasons", async () => {
  const { output, command } = fixture();
  const other = { ...publish, repo: "other/service" };
  register(publish, other);
  const store = new Store();
  try {
    for (const c of [other, { ...publish, mode: "inspect" as const }])
      store
        .ledger(c)
        .ingest("8", [], [{ id: "other", reason: "Already recorded" }]);
    const ledger = store.ledger(publish);
    ledger.ingest(
      "8",
      [],
      [
        { id: "142", reason: "Scan association unavailable" },
        { id: "143", reason: "Diagnosis declined (already_protected)" },
        { id: "144", reason: "private provider message" },
        { id: "145", reason: "Already recorded" },
        { id: "146", reason: "Missing tool decision" },
        { id: "147", reason: "constructor" },
      ],
      ["old"],
    );
    ledger.ingest("9", [], [{ id: "scan:9", reason: "Stale base" }]);
  } finally {
    store.close();
  }
  const before = statSync(db);
  const http = vi.fn();
  vi.stubGlobal("fetch", http);
  vi.spyOn(config, "load").mockImplementation(() => {
    throw Error("credentials");
  });
  const status = ["status", publish.repo];
  expect(await run(status)).toBe(true);
  expect(output()[0]).not.toHaveProperty("scan");
  expect(await run([...status, "--scan", "8"])).toBe(true);
  expect(output()).toMatchObject([
    {
      mode: "publish",
      scan: {
        id: "8",
        skipped: [
          {
            id: "142",
            reason: "Scan association unavailable",
            reconsideration: "new-scan",
            next: expect.stringMatching(/commit/),
          },
          { id: "143", reason: "Diagnosis declined (already_protected)" },
          { id: "144", reason: "Unknown", reconsideration: "unknown" },
          { id: "145", reconsideration: "existing-job" },
          {
            id: "146",
            reason: "Missing tool decision",
            reconsideration: "new-scan",
          },
          { id: "147", reason: "Unknown", reconsideration: "unknown" },
        ],
      },
    },
  ]);
  expect(JSON.stringify(output())).not.toMatch(/private|other/);
  expect(await run([...status, "--scan", "9"])).toBe(true);
  expect(output()[0].scan).toMatchObject({
    skipped: [],
    warning: expect.stringMatching(/stale/i),
  });
  expect(await run([...status, "--scan", "old"])).toBe(true);
  expect(output()[0].scan).toMatchObject({
    skipped: [],
    warning: expect.stringMatching(/does not confirm inspection/i),
  });
  expect(await run([...status, "--scan", "missing"])).toBe(false);
  expect(config.load).not.toHaveBeenCalled();
  expect(command).not.toHaveBeenCalled();
  expect(http).not.toHaveBeenCalled();
  expect(statSync(db).ctimeMs).toBe(before.ctimeMs);
});
it("rejects malformed scan options and unsafe stored identifiers", async () => {
  const { output, errors } = fixture();
  register(publish);
  const store = new Store();
  try {
    store
      .ledger(publish)
      .ingest("8", [], [{ id: "private/path", reason: "Already recorded" }]);
  } finally {
    store.close();
  }
  for (const [index, args] of [
    ["doctor", publish.repo, "--scan", "8"],
    ["status", "--scan", "8"],
    ["status", publish.repo, "--scan"],
    ["status", publish.repo, "--scan", "private/path"],
    ["status", publish.repo, "--scan", "8", "extra"],
  ].entries()) {
    expect(await run(args)).toBe(false);
    expect(errors).toHaveBeenNthCalledWith(
      index + 1,
      expect.stringMatching(/^Usage:/),
    );
  }
  expect(await run(["status", publish.repo, "--scan", "8"])).toBe(false);
  expect(output()[0].issues).toEqual(["Invalid saved settings, jobs or scan"]);
  expect(JSON.stringify([output(), errors.mock.calls])).not.toContain(
    "private",
  );
});
it("fails safely for bad arguments, unknown repositories and a busy store", async () => {
  const { errors, command } = fixture();
  register(example);
  expect(await run(["doctor", "unknown/service"])).toBe(false);
  expect(await run(["status", example.repo, "extra"])).toBe(false);
  const store = new Store();
  try {
    expect(await run(["status"])).toBe(false);
    expect(errors.mock.calls.flat().join(" ")).toMatch(/busy|lock/i);
  } finally {
    store.close();
  }
  expect(command).not.toHaveBeenCalled();
});

function setupDoctor(...rows: config.Config[]) {
  const f = fixture();
  register(...rows);
  vi.stubEnv("SEMGREP_APP_TOKEN", "private-token");
  vi.stubEnv("SEMGREP_API_TOKEN", "private-api");
  vi.stubEnv("FLUE_MODEL", "minimax/MiniMax-M4");
  vi.stubEnv("MINIMAX_API_KEY", "private-provider");
  const access = vi.fn(async () => ({ reader: async () => "private-reader" }));
  const app = {
    bot: example.bot,
    missing: {
      publish: [] as string[],
      inspect: [] as string[],
      verify: [] as string[],
    },
    actions: true,
    access,
  };
  vi.spyOn(config, "appFor").mockResolvedValue(app);
  const state = { branch: "main", project: 200, truncated: false };
  const http = vi.fn(async (url: string, options: RequestInit) => {
    const path = new URL(url).pathname;
    if (path.endsWith("/projects/list"))
      return Response.json({
        projects: [
          {
            name: example.repo,
            id: state.project,
            primaryBranchId: 300,
            scmType: "SCM_TYPE_GITHUB",
            isSemgrepArchived: false,
            isScmArchived: false,
          },
        ],
      });
    if (path.endsWith("/branches/300"))
      return Response.json({ branch: { id: 300, name: "main" } });
    if (options.method === "GET" && path === "/repos/" + example.repo)
      return Response.json({
        full_name: example.repo,
        id: example.githubId,
        default_branch: state.branch,
      });
    if (options.method === "GET" && path.endsWith("/git/trees/main"))
      return Response.json({
        truncated: state.truncated,
        tree: [
          {
            path: "private.js",
            type: "blob",
            mode: "100644",
            sha: "a".repeat(40),
            size: 100,
          },
        ],
      });
    throw Error("private request");
  });
  vi.stubGlobal("fetch", http);
  mkdirSync(".state/pro-rules");
  for (const name of [...common, "p/javascript"]) {
    const rules = [{ id: name }];
    writeFileSync(
      ".state/pro-rules/" + name.slice(2) + ".json",
      JSON.stringify({
        name,
        authenticated: true,
        rules,
        digest: digest(JSON.stringify(rules)),
      }),
    );
  }
  return { ...f, access, app, http, state };
}

it.each([example, publish])(
  "checks $mode permissions and rule coverage using read access only",
  async (c) => {
    const { output, access, http, command } = setupDoctor(c);
    if (c.mode === "inspect") vi.stubEnv("FLUE_MODEL", "invalid");
    const before = statSync(db);
    expect(await run(["doctor", c.repo])).toBe(true);
    expect(output()).toMatchObject([
      { repo: c.repo, mode: c.mode, ready: true, issues: [] },
    ]);
    expect(config.appFor).toHaveBeenCalledWith(c.repo, c.githubId);
    expect(access).toHaveBeenCalledExactlyOnceWith("inspect");
    expect(http).toHaveBeenCalledTimes(4);
    const calls = JSON.stringify(command.mock.calls);
    expect(calls).toContain(semgrepImage);
    expect(calls.includes(nodeImage)).toBe(c.mode === "publish");
    expect(calls + JSON.stringify(output())).not.toContain("private");
    expect(statSync(db).ctimeMs).toBe(before.ctimeMs);
  },
);
it("reports mode-specific permission, image, and rule failures without printing raw errors", async () => {
  const { output, app, command, access } = setupDoctor(publish);
  app.missing.publish.push("pull_requests:write");
  command.mockImplementation((_file, args) => {
    if (Array.isArray(args) && args.includes(nodeImage))
      throw Error("private docker");
    return Buffer.alloc(0);
  });
  writeFileSync(".state/pro-rules/javascript.json", "private rule");
  expect(await run(["doctor"])).toBe(false);
  const [row] = output();
  expect(row.ready).toBe(false);
  expect(row.issues.join(" ")).toMatch(/pull_requests:write/);
  expect(row.issues.join(" ")).toMatch(/image/i);
  expect(row.issues.join(" ")).toMatch(/rule/i);
  expect(JSON.stringify(row)).not.toContain("private");
  expect(access).toHaveBeenCalledExactlyOnceWith("inspect");
});
it("isolates bad repositories and keeps remote errors and credentials private", async () => {
  const { output } = setupDoctor({ ...example, repo: "another/repo" }, example);
  vi.mocked(config.appFor).mockRejectedValueOnce(Error("private-key-path"));
  expect(await run(["doctor"])).toBe(false);
  expect(output()).toMatchObject([
    { repo: "another/repo", ready: false },
    { repo: example.repo, ready: true },
  ]);
  expect(JSON.stringify(output())).not.toContain("private");
});
it("checks provider approval without calling the model", async () => {
  const { output } = setupDoctor(publish);
  vi.stubEnv("FLUE_MODEL", "openai/gpt-5.4-mini");
  vi.stubEnv("OPENAI_API_KEY", "private-key");
  expect(await run(["doctor"])).toBe(false);
  expect(output()[0].issues.join(" ")).toMatch(/provider not approved/i);
});
it("rejects stale GitHub and Semgrep identities", async () => {
  const { state, output } = setupDoctor(example);
  state.branch = "renamed";
  state.project = 999;
  expect(await run(["doctor"])).toBe(false);
  expect(output()[0].issues.join(" ")).toMatch(/GitHub/);
  expect(output()[0].issues.join(" ")).toMatch(/Semgrep/);
});

it("reports a malformed row without hiding the other connections", async () => {
  const other = "another/service";
  const { output } = setupDoctor({ ...example, repo: other }, example);
  const database = new DatabaseSync(db);
  database
    .prepare("UPDATE repositories SET settings=? WHERE id=?")
    .run('{"private":"invalid"}', other);
  database.close();
  for (const command of ["status", "doctor"]) {
    expect(await run([command])).toBe(false);
    const rows = output();
    expect(rows).toContainEqual(
      expect.objectContaining({
        repo: other,
        issues: [expect.stringMatching(/invalid/i)],
      }),
    );
    expect(rows).toContainEqual(
      expect.objectContaining({ repo: example.repo, mode: "inspect" }),
    );
    expect(JSON.stringify(rows)).not.toContain("private");
  }
});
it("checks verify credentials, Docker and Git without trying to fetch or run missing images", async () => {
  const { output, command, app, access } = setupDoctor({
    ...publish,
    mode: "verify",
  });
  app.missing.inspect.push("contents:read");
  app.missing.verify.push("contents:read");
  vi.stubEnv("MINIMAX_API_KEY", "");
  command.mockImplementation(() => {
    throw Error("private failure");
  });
  expect(await run(["doctor"])).toBe(false);
  const issues = output()[0].issues.join(" ");
  expect(issues).toMatch(/MINIMAX_API_KEY/);
  expect(issues).toMatch(/Docker/);
  expect(issues).toMatch(/Git unavailable/);
  expect(issues).toMatch(/contents:read/);
  expect(issues).not.toContain("private");
  expect(access).not.toHaveBeenCalled();
  expect(command.mock.calls.map(([bin, args]) => [bin, args])).toEqual([
    ["git", ["--version"]],
    ["docker", ["version"]],
  ]);
});
it("identifies the required language when a pinned pack is missing", async () => {
  const { output } = setupDoctor(example);
  rmSync(".state/pro-rules/javascript.json");
  expect(await run(["doctor"])).toBe(false);
  expect(output()[0].issues.join(" ")).toMatch(/javascript/);
});
it("reports a missing scanner token separately from approval failures", async () => {
  const { output } = setupDoctor(example);
  vi.stubEnv("SEMGREP_APP_TOKEN", "");
  expect(await run(["doctor"])).toBe(false);
  expect(output()[0].issues).toEqual(["Missing SEMGREP_APP_TOKEN"]);
});
