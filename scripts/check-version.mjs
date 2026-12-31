#!/usr/bin/env node
/**
 * Version and package-identity check. The root package.json is the single
 * release version source; every workspace manifest, internal @badtower/*
 * dependency pin, package-lock.json, and the newest CHANGELOG.md heading
 * must agree with it. Run by `npm run check` so a bump or rename cannot
 * land half-applied.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const failures = [];

const EXPECTED_PACKAGES = {
  "package.json": {
    name: "badtower",
    private: false,
    internalDeps: ["@badtower/plugin-cordinary", "@badtower/station-core"],
  },
  "packages/station-core/package.json": {
    name: "@badtower/station-core",
    private: false,
    internalDeps: [],
  },
  "packages/plugin-cordinary/package.json": {
    name: "@badtower/plugin-cordinary",
    private: false,
    internalDeps: ["@badtower/station-core"],
  },
  "apps/station/package.json": {
    name: "badtower-station",
    private: true,
    internalDeps: ["@badtower/plugin-cordinary", "@badtower/station-core"],
  },
};

function readJson(relative) {
  const file = path.join(ROOT, relative);
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (error) {
    failures.push(`${relative}: cannot read JSON (${error.message})`);
    return null;
  }
}

function expect(label, actual, expected) {
  if (actual !== expected) {
    failures.push(`${label}: ${JSON.stringify(actual)} != ${JSON.stringify(expected)}`);
  }
}

function checkNoLocalFileDeps(label, deps) {
  for (const [dep, spec] of Object.entries(deps ?? {})) {
    if (typeof spec === "string" && spec.startsWith("file:")) {
      failures.push(`${label}: dependency ${dep} uses local file: specifier ${JSON.stringify(spec)}`);
    }
  }
}

const root = readJson("package.json");
if (root === null) {
  console.error(failures.join("\n"));
  process.exit(1);
}
const version = root.version;
if (typeof version !== "string" || version.length === 0) {
  failures.push("package.json: version must be a non-empty string");
}

/** Expand the small workspace globs this repository uses. */
function workspaceManifests() {
  const manifests = [];
  for (const pattern of root.workspaces ?? []) {
    if (!pattern.endsWith("/*")) {
      failures.push(`package.json: unsupported workspace pattern ${pattern}`);
      continue;
    }
    const parent = pattern.slice(0, -2);
    for (const entry of fs.readdirSync(path.join(ROOT, parent), { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const manifest = path.posix.join(parent, entry.name, "package.json");
      if (fs.existsSync(path.join(ROOT, manifest))) manifests.push(manifest);
    }
  }
  return manifests.sort();
}

const manifests = workspaceManifests();
const allManifests = ["package.json", ...manifests];

for (const expectedManifest of Object.keys(EXPECTED_PACKAGES)) {
  if (!allManifests.includes(expectedManifest)) {
    failures.push(`missing expected workspace manifest ${expectedManifest}`);
  }
}

for (const manifest of allManifests) {
  const pkg = manifest === "package.json" ? root : readJson(manifest);
  if (pkg === null) continue;
  expect(`${manifest}: version`, pkg.version, version);
  checkNoLocalFileDeps(manifest, pkg.dependencies);
  checkNoLocalFileDeps(manifest, pkg.devDependencies);
  const spec = EXPECTED_PACKAGES[manifest];
  if (spec === undefined) {
    failures.push(`${manifest}: unexpected workspace manifest not registered in check-version.mjs`);
    continue;
  }
  expect(`${manifest}: name`, pkg.name, spec.name);
  expect(`${manifest}: private`, pkg.private, spec.private);
  for (const dep of spec.internalDeps) {
    expect(`${manifest}: dependencies[${JSON.stringify(dep)}]`, pkg.dependencies?.[dep], version);
  }
}

const lock = readJson("package-lock.json");
if (lock !== null) {
  expect("package-lock.json: name", lock.name, EXPECTED_PACKAGES["package.json"].name);
  expect("package-lock.json: version", lock.version, version);
  for (const manifest of allManifests) {
    const spec = EXPECTED_PACKAGES[manifest];
    if (spec === undefined) continue;
    const key = manifest === "package.json" ? "" : path.posix.dirname(manifest);
    const entry = lock.packages?.[key];
    expect(`package-lock.json: packages[${JSON.stringify(key)}].name`, entry?.name, spec.name);
    expect(`package-lock.json: packages[${JSON.stringify(key)}].version`, entry?.version, version);
    checkNoLocalFileDeps(`package-lock.json: packages[${JSON.stringify(key)}]`, entry?.dependencies);
    for (const dep of spec.internalDeps) {
      expect(
        `package-lock.json: packages[${JSON.stringify(key)}].dependencies[${JSON.stringify(dep)}]`,
        entry?.dependencies?.[dep],
        version,
      );
    }
  }
  for (const pkgKey of Object.keys(lock.packages ?? {})) {
    if (pkgKey.startsWith("../")) {
      failures.push(`package-lock.json: unexpected external relative package entry ${JSON.stringify(pkgKey)}`);
    }
  }
}

const changelogFile = path.join(ROOT, "CHANGELOG.md");
let changelog = "";
try {
  changelog = fs.readFileSync(changelogFile, "utf8");
} catch (error) {
  failures.push(`CHANGELOG.md: cannot read (${error.message})`);
}
// Release headings are exactly `## [version] ...` on one line. Walk the
// file line by line and skip fenced code blocks so a documented example
// cannot be mistaken for a release; a `##` heading without paired
// brackets is malformed rather than silently ignored. The same list
// drives both the newest-release ordering check and the duplicate count.
const releases = [];
// GFM fences: a block opens on three or more backticks or tildes (up to
// three leading spaces) and closes only on the same character repeated
// at least as many times, with nothing else on the line — so a ```
// inside a ```` example does not end it. A backtick opener whose info
// string contains a backtick is not a fence at all.
let fence = null;
for (const line of changelog.split("\n")) {
  if (fence !== null) {
    const closing = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(line);
    if (closing !== null && closing[1][0] === fence.char && closing[1].length >= fence.length) {
      fence = null;
    }
    continue;
  }
  const opening = /^ {0,3}(`{3,}|~{3,})/.exec(line);
  if (opening !== null && (opening[1][0] === "~" || !line.slice(opening[0].length).includes("`"))) {
    fence = { char: opening[1][0], length: opening[1].length };
    continue;
  }
  if (!/^##(?:\s|$)/.test(line)) continue;
  // The bracketed token must be complete: `## [x]]` is malformed, not
  // version x with trailing text.
  const heading = /^##\s+\[([^\]]+)\](?=\s|$)/.exec(line);
  if (heading === null) {
    failures.push(`CHANGELOG.md: release heading is not '## [version] ...': ${JSON.stringify(line)}`);
  } else {
    releases.push({ line, version: heading[1] });
  }
}
if (releases.length === 0) {
  failures.push("CHANGELOG.md: no release headings; the newest release must record the package version");
} else {
  if (releases[0].version !== version) {
    failures.push(`CHANGELOG.md: newest release ${JSON.stringify(releases[0].line)} is not package version ${version}`);
  }
  const occurrences = releases.filter((release) => release.version === version).length;
  if (occurrences !== 1) {
    failures.push(`CHANGELOG.md: expected exactly one '## [${version}]' heading, found ${occurrences}`);
  }
}

if (failures.length > 0) {
  console.error("version check failed:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}

console.log(
  `version check: ${version} consistent across badtower, ` +
    `${manifests.length} workspace manifest(s), package-lock.json and CHANGELOG.md`,
);
