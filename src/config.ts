import { readFileSync, existsSync } from "node:fs";
import { parseEnv } from "node:util";
import { z } from "zod";
import { safePath } from "./container.js";
import { githubApp } from "./github.js";
import { createModel } from "./model.js";
import { ModelConfigurationError, providerNames } from "./providers.js";
import { sensitive } from "./tools.js";

const slug = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/);
const prefix = z
  .string()
  .refine((p) => p.endsWith("/") && safePath(p.slice(0, -1)));
const command = z
  .array(z.string().min(1))
  .nonempty()
  .refine(
    (args) =>
      !args.some((arg) =>
        /^--?(?:api[-_]?key|password|token|secret)(?:=|$)/i.test(arg),
      ),
  );
export const repository = z
  .string()
  .regex(/^[\w-]+\/[\w.-]+$/)
  .refine(safePath);
export const settings = z
  .strictObject({
    repo: repository,
    githubId: z.number().int().positive().optional(),
    branch: z
      .string()
      .regex(/^[\w.-]+(?:\/[\w.-]+)*$/)
      .refine(safePath),
    project: slug,
    deployment: slug,
    branchId: slug,
    components: z.array(
      z.strictObject({
        name: slug,
        root: z.union([prefix, z.literal("")]),
        owner: slug,
        reviewer: slug,
        testRoots: z.array(prefix),
        checks: z.strictObject({
          image: z.string().regex(/^[a-z0-9./_-]+@sha256:[0-9a-f]{64}$/),
          build: command,
          test: command,
          timeout: z.number().int().positive(),
          expectedTests: z.array(z.string().min(1)).nonempty(),
        }),
      }),
    ),
    policyFiles: z.array(z.string().refine(safePath)),
    mode: z.enum(["inspect", "verify", "publish"]).default("inspect"),
    checksApproved: z.boolean().default(false),
    scheduled: z.boolean().default(false),
    runMinutes: z.number().int().positive().max(1440).default(30),
    sourceApproved: z.boolean().default(false),
    approvedProviders: z.array(z.enum(providerNames)).nonempty().optional(),
    isolatedCI: z.boolean().default(false),
    protectedHandoff: z.boolean().default(false),
    bot: z.string().regex(/^[\w-]+\[bot\]$/),
    timeoutMinutes: z.number().int().positive(),
    draftChecks: z
      .array(
        z.strictObject({
          appId: z.number().int().positive(),
          workflowId: z.number().int().positive(),
          event: z.literal("pull_request"),
          job: z.string().min(1),
        }),
      )
      .optional(),
  })
  .refine((c) => !sensitive.test(JSON.stringify(c)))
  .refine(
    (c) =>
      new Set(c.components.map((p) => p.name)).size === c.components.length,
  );
export type Config = z.infer<typeof settings>;
export function readEnv() {
  return existsSync(".env") ? parseEnv(readFileSync(".env", "utf8")) : {};
}
export function readConfig(
  path = process.env.REMEDIATION_CONFIG ?? ".state/worker.json",
) {
  return settings.parse(JSON.parse(readFileSync(path, "utf8")));
}
export function workerSettings(env = readEnv()) {
  const id = process.env.GH_APP_ID || env.GH_APP_ID;
  const path =
    process.env.GH_APP_PRIVATE_KEY_PATH || env.GH_APP_PRIVATE_KEY_PATH;
  const token = process.env.SEMGREP_APP_TOKEN || env.SEMGREP_APP_TOKEN;
  const api = process.env.SEMGREP_API_TOKEN || env.SEMGREP_API_TOKEN || token;
  const deployment =
    process.env.SEMGREP_DEPLOYMENT_ID || env.SEMGREP_DEPLOYMENT_ID;
  return { id, path, token, api, deployment };
}
export function appFor(
  repo: string,
  githubId?: number,
  { id, path } = workerSettings(),
) {
  if (!id || !path) throw Error("Missing GitHub App settings");
  return githubApp(repo, id, readFileSync(path, "utf8"), githubId);
}
// Only fixed setup messages are safe to include in doctor output.
export class ConfigurationError extends Error {}
export function approvals(config: Config) {
  if (config.mode !== "inspect") {
    if (!config.sourceApproved)
      throw new ConfigurationError("Source processing unavailable");
    if (!config.checksApproved || !config.components.length)
      throw new ConfigurationError("Checks not approved");
  }
  if (
    config.mode === "publish" &&
    (!config.isolatedCI || !config.protectedHandoff || !config.draftChecks)
  )
    throw new ConfigurationError("Publishing unavailable");
}
export function load(config = readConfig(), protectedValues: string[] = []) {
  approvals(config);
  const env = readEnv();
  const { token, api } = workerSettings(env);
  if (!token || !api) throw new ConfigurationError("Missing SEMGREP_APP_TOKEN");
  protectedValues.push(token, api);
  const model =
    config.mode === "inspect"
      ? undefined
      : createModel({
          file: env,
          protectedValues,
        });
  // Existing source approvals predate all providers except MiniMax.
  if (
    model &&
    !(config.approvedProviders ?? ["minimax"]).includes(
      model.selection.provider,
    )
  )
    throw new ModelConfigurationError("Model provider not approved");
  return { config, token, api, model };
}
