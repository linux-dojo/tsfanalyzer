// Compiles one frontend source file, with whatever it imports, and loads it, so
// the harnesses exercise the real code rather than a copy of it.

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const TSC = [
  join(ROOT, "frontend/node_modules/typescript/bin/tsc"),
  "/usr/local/lib/node_modules_global/lib/node_modules/typescript/bin/tsc",
].find((p) => existsSync(p));

export async function loadModule(name) {
  if (!TSC) throw new Error("typescript not found: run npm install in frontend/");
  const out = mkdtempSync(join(tmpdir(), "pants-verify-"));
  try {
    execFileSync(process.execPath, [
      TSC, join(ROOT, "frontend/src/logs", name), "--outDir", out,
      "--target", "es2020", "--module", "esnext", "--moduleResolution", "bundler", "--skipLibCheck",
    ], { stdio: "inherit" });
    // the bundler resolves "./x"; node wants "./x.js"
    for (const f of readdirSync(out)) {
      const p = join(out, f);
      writeFileSync(p, readFileSync(p, "utf8").replace(/(from "\.\/[\w-]+)"/g, '$1.js"'));
    }
    writeFileSync(join(out, "package.json"), '{"type":"module"}');
    return await import(pathToFileURL(join(out, name.replace(/\.ts$/, ".js"))).href);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}
