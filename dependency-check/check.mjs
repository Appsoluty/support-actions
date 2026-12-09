#!/usr/bin/env node
// Finds outdated and vulnerable dependencies in the checked-out repository and
// reports them to the Appsoluty support dashboard. No npm dependencies: runs on
// the plain Node that setup-node installs.
//
// Environment:
//   DASHBOARD_URL        e.g. https://support.appsoluty.com
//   ECOSYSTEMS           comma separated: gradle,composer,npm,pub,nuget,pypi
//   DRY_RUN=1            print the report instead of sending it
//   ACTIONS_ID_TOKEN_*   provided by GitHub when the job has id-token: write

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

// --- Version helpers ------------------------------------------------------------

export function parseVersion(v) {
  const m = String(v ?? "").match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  return m ? [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)] : undefined;
}

export function updateType(current, latest) {
  const a = parseVersion(current);
  const b = parseVersion(latest);
  if (!a || !b) return "minor";
  if (b[0] !== a[0]) return "major";
  if (b[1] !== a[1]) return "minor";
  return "patch";
}

const isNewer = (current, latest) => {
  const a = parseVersion(current);
  const b = parseVersion(latest);
  if (!a || !b) return current !== latest;
  for (let i = 0; i < 3; i++) if (b[i] !== a[i]) return b[i] > a[i];
  return false;
};

// --- Ecosystem parsers (pure, unit-tested in check.test.mjs) -----------------------

/** ben-manes gradle-versions-plugin JSON report. */
export function parseGradle(report) {
  const outdated = (report.outdated?.dependencies ?? []).map((d) => {
    const latest = d.available?.release ?? d.available?.milestone ?? d.available?.integration;
    return { name: `${d.group}:${d.name}`, ecosystem: "gradle", current: d.version, latest, updateType: updateType(d.version, latest) };
  });
  return { outdated: outdated.filter((d) => d.latest), upToDate: report.current?.count ?? 0 };
}

/** `composer outdated --direct --format=json` plus the number of direct packages. */
export function parseComposer(report, directCount) {
  const outdated = (report.installed ?? [])
    .filter((p) => p.latest && p.latest !== p.version && !String(p.latest).startsWith("dev-"))
    .map((p) => ({
      name: p.name,
      ecosystem: "composer",
      current: String(p.version).replace(/^v/, ""),
      latest: String(p.latest).replace(/^v/, ""),
      updateType: updateType(p.version, p.latest),
    }));
  return { outdated, upToDate: Math.max(0, directCount - outdated.length) };
}

/** `npm outdated --json` (or pnpm's equivalent shape) plus package.json. */
export function parseNpm(report, pkg) {
  const direct = { ...pkg.dependencies, ...pkg.devDependencies };
  const outdated = Object.entries(report ?? {})
    .filter(([name, info]) => name in direct && info.latest && info.current && isNewer(info.current, info.latest))
    .map(([name, info]) => ({ name, ecosystem: "npm", current: info.current, latest: info.latest, updateType: updateType(info.current, info.latest) }));
  return { outdated, upToDate: Math.max(0, Object.keys(direct).length - outdated.length) };
}

/** `flutter pub outdated --json`, direct dependencies only. */
export function parsePub(report) {
  const direct = (report.packages ?? []).filter((p) => p.kind === "direct" || p.kind === "dev");
  const outdated = direct
    .filter((p) => p.current?.version && p.latest?.version && isNewer(p.current.version, p.latest.version))
    .map((p) => ({
      name: p.package,
      ecosystem: "pub",
      current: p.current.version,
      latest: p.latest.version,
      updateType: updateType(p.current.version, p.latest.version),
    }));
  return { outdated, upToDate: direct.length - outdated.length };
}

/** `dotnet list package --outdated --format json`. */
export function parseNuget(report) {
  const seen = new Map();
  for (const project of report.projects ?? []) {
    for (const framework of project.frameworks ?? []) {
      for (const p of framework.topLevelPackages ?? []) {
        if (p.latestVersion && p.resolvedVersion && isNewer(p.resolvedVersion, p.latestVersion)) {
          seen.set(p.id, { name: p.id, ecosystem: "nuget", current: p.resolvedVersion, latest: p.latestVersion, updateType: updateType(p.resolvedVersion, p.latestVersion) });
        }
      }
    }
  }
  return { outdated: [...seen.values()], upToDate: 0 };
}

/** `pip list --outdated --format=json` filtered to the packages the project declares. */
export function parsePip(report, declared) {
  const wanted = new Set(declared.map((n) => n.toLowerCase().replace(/_/g, "-")));
  const outdated = (report ?? [])
    .filter((p) => wanted.size === 0 || wanted.has(p.name.toLowerCase().replace(/_/g, "-")))
    .map((p) => ({ name: p.name, ecosystem: "pypi", current: p.version, latest: p.latest_version, updateType: updateType(p.version, p.latest_version) }));
  return { outdated, upToDate: Math.max(0, wanted.size - outdated.length) };
}

/** Package names declared in requirements.txt / pyproject.toml (best effort). */
export function declaredPythonPackages(requirements = "", pyproject = "") {
  const names = new Set();
  for (const line of requirements.split("\n")) {
    const m = line.trim().match(/^([A-Za-z0-9_.-]+)/);
    if (m && !line.trim().startsWith("-")) names.add(m[1]);
  }
  const deps = pyproject.match(/dependencies\s*=\s*\[([\s\S]*?)\]/);
  for (const m of deps?.[1].matchAll(/["']([A-Za-z0-9_.-]+)/g) ?? []) names.add(m[1]);
  return [...names];
}

const osvEcosystems = { Maven: "gradle", Packagist: "composer", npm: "npm", Pub: "pub", NuGet: "nuget", PyPI: "pypi" };

function severityOf(vuln, group) {
  const label = String(vuln.database_specific?.severity ?? "").toLowerCase();
  if (["critical", "high", "moderate", "low"].includes(label)) return label;
  if (label === "medium") return "moderate";
  const score = Number(group?.max_severity);
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "moderate";
  return score > 0 ? "low" : "moderate";
}

/** OSV-Scanner JSON: one advisory (the most severe) per vulnerable package. */
export function parseOsv(report) {
  const rank = { critical: 0, high: 1, moderate: 2, low: 3 };
  const found = new Map();
  for (const result of report.results ?? []) {
    for (const entry of result.packages ?? []) {
      const ecosystem = osvEcosystems[entry.package?.ecosystem];
      if (!ecosystem) continue;
      for (const vuln of entry.vulnerabilities ?? []) {
        const group = (entry.groups ?? []).find((g) => g.ids?.includes(vuln.id));
        const fixed = (vuln.affected ?? [])
          .flatMap((a) => a.ranges ?? [])
          .flatMap((r) => r.events ?? [])
          .map((e) => e.fixed)
          .filter(Boolean)
          .find((v) => isNewer(entry.package.version, v));
        const candidate = {
          name: entry.package.name,
          ecosystem,
          current: entry.package.version,
          fixed,
          vulnerability: {
            id: (vuln.aliases ?? []).find((a) => a.startsWith("CVE-")) ?? vuln.id,
            severity: severityOf(vuln, group),
            summary: String(vuln.summary ?? vuln.details ?? "").slice(0, 300) || vuln.id,
          },
        };
        const key = `${ecosystem}:${entry.package.name}`;
        const existing = found.get(key);
        if (!existing || rank[candidate.vulnerability.severity] < rank[existing.vulnerability.severity]) found.set(key, candidate);
      }
    }
  }
  return [...found.values()];
}

/** Outdated list + advisories → the dashboard's item list. */
export function mergeFindings(outdated, advisories) {
  const items = outdated.map((o) => ({ ...o }));
  for (const adv of advisories) {
    const match = items.find((i) => i.ecosystem === adv.ecosystem && i.name.toLowerCase().endsWith(adv.name.toLowerCase()));
    if (match) match.vulnerability = adv.vulnerability;
    else
      items.push({
        name: adv.name,
        ecosystem: adv.ecosystem,
        current: adv.current,
        latest: adv.fixed ?? adv.current,
        updateType: adv.fixed ? updateType(adv.current, adv.fixed) : "patch",
        vulnerability: adv.vulnerability,
      });
  }
  return items;
}

// --- Running the tools ----------------------------------------------------------------

function run(cmd, args, { allowFailure = false, cwd = process.cwd() } = {}) {
  try {
    return execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024 });
  } catch (err) {
    // `npm outdated` and `composer outdated` exit 1 when something is outdated.
    if (allowFailure && err.stdout) return err.stdout;
    const detail = (err.stderr || err.message || "").toString().trim().split("\n").slice(-5).join(" ");
    throw new Error(`${cmd} ${args.join(" ")} failed: ${detail}`);
  }
}

const json = (text) => JSON.parse(text.slice(text.search(/[[{]/)));

const GRADLE_INIT = `initscript {
  repositories { gradlePluginPortal() }
  dependencies { classpath("com.github.ben-manes:gradle-versions-plugin:0.52.0") }
}
rootProject {
  apply plugin: com.github.benmanes.gradle.versions.VersionsPlugin
  tasks.named("dependencyUpdates").configure {
    rejectVersionIf { candidate ->
      def v = candidate.version.toLowerCase()
      ["alpha", "beta", "rc", "-m", "eap", "dev", "snapshot"].any { v.contains(it) }
    }
  }
}
`;

const checks = {
  gradle() {
    const init = path.join(mkdtempSync(path.join(tmpdir(), "deps-")), "versions.gradle");
    writeFileSync(init, GRADLE_INIT);
    run("./gradlew", ["--init-script", init, "dependencyUpdates", "-DoutputFormatter=json", "-DoutputDir=build/support-dashboard", "-q", "--no-daemon"]);
    return parseGradle(JSON.parse(readFileSync("build/support-dashboard/report.json", "utf8")));
  },
  composer() {
    run("composer", ["install", "--no-interaction", "--no-scripts", "--no-progress", "--ignore-platform-reqs"]);
    const manifest = JSON.parse(readFileSync("composer.json", "utf8"));
    // Platform requirements like "php" or "ext-json" are not packages.
    const direct = Object.keys({ ...manifest.require, ...manifest["require-dev"] }).filter((n) => n.includes("/")).length;
    return parseComposer(json(run("composer", ["outdated", "--direct", "--format=json", "--no-interaction"], { allowFailure: true })), direct);
  },
  npm() {
    const pkg = JSON.parse(readFileSync("package.json", "utf8"));
    if (existsSync("pnpm-lock.yaml")) {
      run("npx", ["--yes", "pnpm@9", "install", "--frozen-lockfile", "--ignore-scripts"]);
      return parseNpm(json(run("npx", ["--yes", "pnpm@9", "outdated", "--format", "json"], { allowFailure: true }) || "{}"), pkg);
    }
    run("npm", existsSync("package-lock.json") ? ["ci", "--ignore-scripts", "--no-audit", "--no-fund"] : ["install", "--ignore-scripts", "--no-audit", "--no-fund"]);
    return parseNpm(json(run("npm", ["outdated", "--json"], { allowFailure: true }) || "{}"), pkg);
  },
  pub() {
    run("flutter", ["pub", "get"]);
    return parsePub(json(run("flutter", ["pub", "outdated", "--json", "--no-dev-dependencies"])));
  },
  nuget() {
    run("dotnet", ["restore"]);
    return parseNuget(json(run("dotnet", ["list", "package", "--outdated", "--format", "json"])));
  },
  pypi() {
    const venv = path.join(mkdtempSync(path.join(tmpdir(), "venv-")), "v");
    run("python", ["-m", "venv", venv]);
    const pip = path.join(venv, "bin", "pip");
    if (existsSync("requirements.txt")) run(pip, ["install", "-q", "-r", "requirements.txt"]);
    else run(pip, ["install", "-q", "."]);
    const declared = declaredPythonPackages(
      existsSync("requirements.txt") ? readFileSync("requirements.txt", "utf8") : "",
      existsSync("pyproject.toml") ? readFileSync("pyproject.toml", "utf8") : "",
    );
    return parsePip(json(run(pip, ["list", "--outdated", "--format=json"])), declared);
  },
};

function scanVulnerabilities() {
  const bin = path.join(mkdtempSync(path.join(tmpdir(), "osv-")), "osv-scanner");
  const asset = `osv-scanner_${process.platform}_${process.arch === "x64" ? "amd64" : process.arch}`;
  run("curl", ["-sSfL", "-o", bin, `https://github.com/google/osv-scanner/releases/latest/download/${asset}`]);
  run("chmod", ["+x", bin]);
  // Exit code 1 means "vulnerabilities found".
  const out = run(bin, ["scan", "source", "--recursive", "--format", "json", "."], { allowFailure: true });
  return parseOsv(json(out || "{}"));
}

async function oidcToken(audience) {
  const { ACTIONS_ID_TOKEN_REQUEST_URL: url, ACTIONS_ID_TOKEN_REQUEST_TOKEN: token } = process.env;
  if (!url || !token) throw new Error("No OIDC token available: the job needs `permissions: id-token: write`");
  const response = await fetch(`${url}&audience=${encodeURIComponent(audience)}`, { headers: { Authorization: `bearer ${token}` } });
  if (!response.ok) throw new Error(`Could not get an OIDC token (${response.status})`);
  return (await response.json()).value;
}

async function main() {
  const dashboard = (process.env.DASHBOARD_URL ?? "https://support.appsoluty.com").replace(/\/$/, "");
  const ecosystems = (process.env.ECOSYSTEMS ?? "").split(",").map((e) => e.trim()).filter(Boolean);
  const errors = [];
  let outdated = [];
  let upToDate = 0;
  let succeeded = 0;

  for (const ecosystem of ecosystems) {
    if (!checks[ecosystem]) continue;
    console.log(`::group::${ecosystem}`);
    try {
      const result = checks[ecosystem]();
      outdated = outdated.concat(result.outdated);
      upToDate += result.upToDate;
      succeeded++;
      console.log(`${result.outdated.length} outdated, ${result.upToDate} up to date`);
    } catch (err) {
      errors.push(`${ecosystem}: ${err.message}`);
      console.log(`::warning::${ecosystem} check failed: ${err.message}`);
    }
    console.log("::endgroup::");
  }

  let advisories = [];
  try {
    advisories = scanVulnerabilities();
  } catch (err) {
    errors.push(`osv-scanner: ${err.message}`);
  }

  const report = {
    status: ecosystems.length && succeeded === 0 ? "failed" : "success",
    error: errors.length ? errors.join("\n").slice(0, 2000) : undefined,
    upToDate,
    items: mergeFindings(outdated, advisories),
  };
  if (!ecosystems.length) report.error = "No supported dependency manifest found";

  if (process.env.DRY_RUN) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  const response = await fetch(`${dashboard}/api/ingest/dependencies`, {
    method: "POST",
    headers: { Authorization: `Bearer ${await oidcToken(dashboard)}`, "Content-Type": "application/json" },
    body: JSON.stringify(report),
  });
  const body = await response.text();
  if (!response.ok) throw new Error(`Dashboard rejected the report (${response.status}): ${body}`);
  console.log(`Reported ${report.items.length} findings to ${dashboard}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(`::error::${err.message}`);
    process.exit(1);
  });
}
