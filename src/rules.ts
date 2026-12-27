import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  existsSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { parseEnv } from "node:util";
import { extname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { parse } from "yaml";
import { z } from "zod";

import { remaining } from "./deadline.js";

export const common = [
  "p/default",
  "p/owasp-top-ten",
  "p/comment",
  "p/cwe-top-25",
  "p/r2c-security-audit",
  "p/secure-defaults",
];
const mapping: Record<string, string> = {
  java: "java",
  go: "golang",
  py: "python",
  pyi: "python",
  js: "javascript",
  jsx: "javascript",
  mjs: "javascript",
  cjs: "javascript",
  ts: "typescript",
  tsx: "typescript",
  cts: "typescript",
  mts: "typescript",
  rb: "ruby",
  php: "php",
};
export const digest = (text: string | Buffer) =>
  createHash("sha256").update(text).digest("hex");
export function selectPacks(
  paths: string[],
  extra: Record<string, string> = {},
) {
  const languages = new Set<string>(),
    unknown: string[] = [];
  for (const path of paths) {
    const ext = extname(path).slice(1).toLowerCase();
    const language = Object.hasOwn(mapping, ext)
      ? mapping[ext]
      : Object.hasOwn(extra, ext)
        ? extra[ext]
        : null;
    if (language) languages.add(language);
    else unknown.push(path);
  }
  const names = [...languages].sort();
  return {
    languages: names,
    packs: [...common, ...names.map((l) => "p/" + l)],
    unknown,
  };
}
const pack = z.object({
  rules: z.array(z.object({ id: z.string().min(1) }).passthrough()).nonempty(),
});
type Rule = z.infer<typeof pack>["rules"][number];
export function resolveRules(names: string[], sources: Record<string, Rule[]>) {
  const byId = new Map<string, Rule>();
  for (const name of names) {
    const list = sources[name];
    if (!list?.length) throw Error("Missing ruleset " + name);
    for (const rule of list) {
      const other = byId.get(rule.id);
      if (other && JSON.stringify(rule) !== JSON.stringify(other))
        throw Error("Conflicting rule " + rule.id);
      byId.set(rule.id, rule);
    }
  }
  const rules = [...byId.values()];
  return { rules, digest: digest(JSON.stringify({ names, rules })) };
}

function parsePack(text: string) {
  return pack.parse(parse(text, { schema: "core", maxAliasCount: 1000 })).rules;
}
export const packPath = (dir: string, name: string) => {
  if (!/^p\/[a-z0-9-]+$/.test(name)) throw Error("Invalid pack name");
  return join(dir, name.slice(2) + ".json");
};
export type RuleSnapshot = ReturnType<typeof selectPacks> &
  ReturnType<typeof resolveRules>;
export function snapshot(
  paths: string[],
  dir: string,
  extra: Rule[] = [],
  mapping: Record<string, string> = {},
): RuleSnapshot {
  const selection = selectPacks(paths, mapping);
  const sources: Record<string, Rule[]> = {};
  for (const name of selection.packs) {
    const saved = JSON.parse(readFileSync(packPath(dir, name), "utf8"));
    const rules = pack.parse(saved).rules;
    if (
      saved.authenticated !== true ||
      saved.name !== name ||
      digest(JSON.stringify(rules)) !== saved.digest
    )
      throw Error("Invalid ruleset " + name);
    sources[name] = rules;
  }
  if (extra.length) sources.policy = extra;
  return { ...selection, ...resolveRules(Object.keys(sources), sources) };
}
export function policyRules(path: string) {
  return parsePack(readFileSync(path, "utf8"));
}

export async function preparePacks(
  dir: string,
  names: string[],
  token: string,
  {
    progress,
    saved,
  }: {
    progress?: (name: string) => void;
    saved?: (name: string, count: number) => void;
  } = {},
) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const name of new Set(names)) {
    progress?.(name);
    const path = packPath(dir, name);
    if (existsSync(path)) continue;
    const response = await fetch("https://semgrep.dev/c/" + name, {
      headers: { Authorization: "Bearer " + token },
      redirect: "error",
      signal: AbortSignal.timeout(remaining(60000)),
    });
    if (!response.ok)
      throw Error("Cannot resolve " + name + " (" + response.status + ")");
    const rules = parsePack(await response.text());
    const partial = path + "." + randomUUID() + ".tmp";
    const fd = openSync(partial, "wx", 0o600);
    try {
      writeFileSync(
        fd,
        JSON.stringify({
          name,
          authenticated: true,
          digest: digest(JSON.stringify(rules)),
          rules,
        }),
      );
      // Publish only complete packs, without replacing a pin another downloader just saved.
      linkSync(partial, path);
    } finally {
      closeSync(fd);
      unlinkSync(partial);
    }
    saved?.(name, rules.length);
  }
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const token =
    process.env.SEMGREP_APP_TOKEN ||
    parseEnv(readFileSync(".env", "utf8")).SEMGREP_APP_TOKEN;
  if (!token) throw Error("Missing SEMGREP_APP_TOKEN");
  await preparePacks(
    process.env.RULES_DIR || ".state/pro-rules",
    [...common, ...process.argv.slice(2).map((x) => "p/" + x)],
    token,
    { saved: console.log },
  );
}
