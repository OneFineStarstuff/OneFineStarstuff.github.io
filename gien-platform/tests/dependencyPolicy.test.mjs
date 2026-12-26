import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

const packageRoot = path.resolve(import.meta.dirname, "..");
const manifest = JSON.parse(fs.readFileSync(path.join(packageRoot, "package.json"), "utf8"));
const lockPath = path.join(packageRoot, "package-lock.json");

const requiredRanges = {
  "react-router-dom": "^7.18.5",
  "@vitejs/plugin-react": "^5.2.0",
  vite: "^6.4.6",
};

const minimumLockedVersions = {
  vite: "6.4.6",
  "@vitejs/plugin-react": "5.2.0",
  "react-router-dom": "7.18.5",
  "react-router": "7.18.5",
  esbuild: "0.25.0",
};

function versionAtLeast(actual, minimum) {
  const parse = (value) => value.split(".").map((part) => Number(part));
  const left = parse(actual);
  const right = parse(minimum);
  for (let index = 0; index < right.length; index += 1) {
    if ((left[index] ?? 0) > (right[index] ?? 0)) return true;
    if ((left[index] ?? 0) < (right[index] ?? 0)) return false;
  }
  return true;
}

test("GIEN platform declares the reviewed dependency remediation ranges", () => {
  for (const [name, requiredRange] of Object.entries(requiredRanges)) {
    assert.equal(manifest.dependencies?.[name] ?? manifest.devDependencies?.[name], requiredRange, name);
  }
});

test("npm lockfile root declarations match package.json", () => {
  assert.ok(fs.existsSync(lockPath), "package-lock.json must be committed");
  const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
  assert.equal(lock.lockfileVersion, 3);
  const root = lock.packages?.[""];
  assert.ok(root, "lockfile must include the root package entry");

  for (const section of ["dependencies", "devDependencies"]) {
    assert.deepEqual(root[section] ?? {}, manifest[section] ?? {}, section);
  }
});

test("resolved dependency tree meets the reviewed minimum versions", () => {
  assert.ok(fs.existsSync(lockPath), "package-lock.json must be committed");
  const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));

  for (const [name, minimum] of Object.entries(minimumLockedVersions)) {
    const resolved = lock.packages?.[`node_modules/${name}`]?.version;
    assert.ok(resolved, `${name} must be present in the lockfile`);
    assert.ok(versionAtLeast(resolved, minimum), `${name} resolved to ${resolved}; expected >= ${minimum}`);
  }
});
