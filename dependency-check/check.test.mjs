import assert from "node:assert/strict";
import { test } from "node:test";
import {
  checkCatalogEntries,
  compareVersions,
  declaredPythonPackages,
  latestVersion,
  parseCatalog,
  mergeFindings,
  parseComposer,
  parseGradle,
  parseNpm,
  parseNuget,
  parseOsv,
  parsePip,
  parsePub,
  updateType,
} from "./check.mjs";

test("updateType compares major, minor and patch", () => {
  assert.equal(updateType("1.2.3", "2.0.0"), "major");
  assert.equal(updateType("1.2.3", "1.4.0"), "minor");
  assert.equal(updateType("1.2.3", "1.2.9"), "patch");
  assert.equal(updateType("v12.31.1", "12.36.0"), "minor");
});

test("gradle report", () => {
  const r = parseGradle({
    current: { count: 41 },
    outdated: {
      dependencies: [
        { group: "io.ktor", name: "ktor-client-core", version: "3.1.3", available: { release: "3.3.1" } },
        { group: "x", name: "only-milestone", version: "1.0.0", available: { release: null, milestone: "2.0.0-M1" } },
      ],
    },
  });
  assert.equal(r.upToDate, 41);
  assert.deepEqual(r.outdated[0], { name: "io.ktor:ktor-client-core", ecosystem: "gradle", current: "3.1.3", latest: "3.3.1", updateType: "minor" });
  assert.equal(r.outdated[1].latest, "2.0.0-M1");
});

test("composer report skips dev branches", () => {
  const r = parseComposer(
    {
      installed: [
        { name: "laravel/framework", version: "v12.31.1", latest: "v12.36.0" },
        { name: "acme/lib", version: "1.0.0", latest: "dev-main" },
        { name: "same/version", version: "2.0.0", latest: "2.0.0" },
      ],
    },
    10,
  );
  assert.deepEqual(r.outdated.map((o) => [o.name, o.current, o.latest]), [["laravel/framework", "12.31.1", "12.36.0"]]);
  assert.equal(r.upToDate, 9);
});

test("npm report keeps direct dependencies only", () => {
  const r = parseNpm(
    { axios: { current: "1.8.1", wanted: "1.8.4", latest: "1.12.2" }, "transitive-dep": { current: "1.0.0", latest: "2.0.0" } },
    { dependencies: { axios: "^1.8.1", react: "19.0.0" }, devDependencies: { typescript: "^5" } },
  );
  assert.equal(r.outdated.length, 1);
  assert.equal(r.outdated[0].name, "axios");
  assert.equal(r.upToDate, 2);
});

test("pub report", () => {
  const r = parsePub({
    packages: [
      { package: "dio", kind: "direct", current: { version: "5.7.0" }, latest: { version: "5.9.0" } },
      { package: "http", kind: "transitive", current: { version: "1.0.0" }, latest: { version: "2.0.0" } },
      { package: "lints", kind: "dev", current: { version: "4.0.0" }, latest: { version: "4.0.0" } },
    ],
  });
  assert.deepEqual(r.outdated.map((o) => o.name), ["dio"]);
  assert.equal(r.upToDate, 1);
});

test("nuget report de-duplicates across frameworks", () => {
  const pkg = { id: "Serilog", resolvedVersion: "3.1.1", latestVersion: "4.2.0" };
  const r = parseNuget({ projects: [{ frameworks: [{ topLevelPackages: [pkg] }, { topLevelPackages: [pkg] }] }] });
  assert.equal(r.outdated.length, 1);
  assert.equal(r.outdated[0].updateType, "major");
});

test("pip report filtered to declared packages", () => {
  const declared = declaredPythonPackages("fastapi==0.110.3\n# comment\n-r other.txt\nstarlette>=0.37\n", 'dependencies = ["pydantic>=2", "asyncpg"]');
  assert.deepEqual(declared.sort(), ["asyncpg", "fastapi", "pydantic", "starlette"]);
  const r = parsePip(
    [
      { name: "fastapi", version: "0.110.3", latest_version: "0.119.0" },
      { name: "anyio", version: "4.0.0", latest_version: "4.6.0" },
    ],
    declared,
  );
  assert.deepEqual(r.outdated.map((o) => o.name), ["fastapi"]);
});

test("osv report picks the most severe advisory and the fix version", () => {
  const advisories = parseOsv({
    results: [
      {
        packages: [
          {
            package: { name: "axios", version: "1.8.1", ecosystem: "npm" },
            vulnerabilities: [
              { id: "GHSA-low", summary: "minor thing", database_specific: { severity: "LOW" } },
              {
                id: "GHSA-4hjh",
                aliases: ["CVE-2025-58754"],
                summary: "Unbounded response size",
                database_specific: { severity: "HIGH" },
                affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "1.12.0" }] }] }],
              },
            ],
            groups: [{ ids: ["GHSA-4hjh"], max_severity: "7.5" }],
          },
          { package: { name: "unknown", version: "1", ecosystem: "Hex" }, vulnerabilities: [{ id: "X" }] },
        ],
      },
    ],
  });
  assert.equal(advisories.length, 1);
  assert.equal(advisories[0].vulnerability.id, "CVE-2025-58754");
  assert.equal(advisories[0].vulnerability.severity, "high");
  assert.equal(advisories[0].fixed, "1.12.0");
});

test("merge attaches advisories and adds vulnerable packages that are not outdated", () => {
  const items = mergeFindings(
    [{ name: "axios", ecosystem: "npm", current: "1.8.1", latest: "1.12.2", updateType: "minor" }],
    [
      { name: "axios", ecosystem: "npm", current: "1.8.1", fixed: "1.12.0", vulnerability: { id: "CVE-1", severity: "high", summary: "x" } },
      { name: "org.yaml:snakeyaml", ecosystem: "gradle", current: "1.33", fixed: "2.0", vulnerability: { id: "CVE-2", severity: "critical", summary: "y" } },
    ],
  );
  assert.equal(items[0].vulnerability.id, "CVE-1");
  assert.deepEqual(items[1], {
    name: "org.yaml:snakeyaml",
    ecosystem: "gradle",
    current: "1.33",
    latest: "2.0",
    updateType: "major",
    vulnerability: { id: "CVE-2", severity: "critical", summary: "y" },
  });
});

test("version catalog: libraries and plugins with refs, inline and string notation", () => {
  const toml = `
[versions]
kotlin = "2.1.0"
ktor = "3.0.1"
agp = { strictly = "8.7.2" }
dynamic = "1.+"

[libraries]
ktor-core = { module = "io.ktor:ktor-client-core", version.ref = "ktor" } # comment
ktor-okhttp = { group = "io.ktor", name = "ktor-client-okhttp", version = { ref = "ktor" } }
"coil" = "io.coil-kt.coil3:coil-compose:3.0.4"
compose-bom = { module = "androidx.compose:compose-bom", version = "2024.10.00" }
bom-managed = { module = "androidx.compose.ui:ui" }
dyn = { module = "x.y:z", version.ref = "dynamic" }

[plugins]
kotlinMultiplatform = { id = "org.jetbrains.kotlin.multiplatform", version.ref = "kotlin" }
androidApplication = { id = "com.android.application", version.ref = "agp" }

[bundles]
ktor = ["ktor-core", "ktor-okhttp"]
`;
  assert.deepEqual(
    parseCatalog(toml).map((e) => `${e.name}@${e.current}${e.plugin ? " (plugin)" : ""}`),
    [
      "io.ktor:ktor-client-core@3.0.1",
      "io.ktor:ktor-client-okhttp@3.0.1",
      "io.coil-kt.coil3:coil-compose@3.0.4",
      "androidx.compose:compose-bom@2024.10.00",
      "org.jetbrains.kotlin.multiplatform@2.1.0 (plugin)",
      "com.android.application@8.7.2 (plugin)",
    ],
  );
});

test("versions: releases beat pre-releases, stable only unless already on a pre-release", () => {
  assert.equal(compareVersions("1.10.0", "1.9.9"), 1);
  assert.equal(compareVersions("1.8.0", "1.8.0-beta01"), 1);
  assert.equal(compareVersions("2.1.0", "2.1"), 0);
  assert.equal(latestVersion("2.1.0", ["2.1.0", "2.1.20", "2.2.0-Beta1", "2.1.21-RC"]), "2.1.20");
  assert.equal(latestVersion("1.8.0-alpha02", ["1.8.0-alpha02", "1.8.0-beta01", "1.7.3"]), "1.8.0-beta01");
});

test("catalog entries are compared with the published versions", async () => {
  const published = { "io.ktor:ktor-client-core": ["3.0.1", "3.1.0", "3.2.0-eap-1"], "a:b": ["1.0.0"] };
  const result = await checkCatalogEntries(
    [
      { name: "io.ktor:ktor-client-core", group: "io.ktor", artifact: "ktor-client-core", current: "3.0.1" },
      { name: "a:b", group: "a", artifact: "b", current: "1.0.0" },
      { name: "private:lib", group: "private", artifact: "lib", current: "1.0.0" },
    ],
    async (g, a) => published[`${g}:${a}`] ?? [],
  );
  assert.deepEqual(result.outdated, [{ name: "io.ktor:ktor-client-core", ecosystem: "gradle", current: "3.0.1", latest: "3.1.0", updateType: "minor" }]);
  assert.equal(result.upToDate, 1);
  assert.deepEqual(result.unknown, ["private:lib"]);
});
