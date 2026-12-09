// Launch the real Flask app using the local virtual environment when present.
// Usage: npm run dev -- [port], or npm run test:flask.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const venvPython = path.join(root, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
const python = process.env.PYTHON || (existsSync(venvPython) ? venvPython : "python");
const args = process.argv[2] === "--test"
  ? ["-B", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"]
  : ["-B", "main.py", ...process.argv.slice(2)];

const child = spawn(python, args, { cwd: root, stdio: "inherit" });
child.on("error", (error) => {
  console.error(`Could not start Python: ${error.message}. Install requirements.txt in .venv or set PYTHON.`);
  process.exitCode = 1;
});
child.on("exit", (code) => { process.exitCode = code ?? 1; });
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => child.kill(signal));
}
process.on("exit", () => { if (!child.killed) child.kill(); });
