import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFile, readdir } from "node:fs/promises";

const config = JSON.parse(await readFile(new URL("../vercel.json", import.meta.url), "utf8"));
const headers = Object.fromEntries(config.headers[0].headers.map(({ key, value }) => [key.toLowerCase(), value]));
let server;
let origin;

before(async () => {
  server = spawn(process.execPath, ["scripts/dev-server.mjs", "0"], {
    cwd: new URL("..", import.meta.url), stdio: ["ignore", "pipe", "pipe"],
  });
  origin = await new Promise((resolve, reject) => {
    let output = "";
    server.once("error", reject);
    server.once("exit", (code) => reject(new Error(`Server exited: ${code}`)));
    server.stdout.on("data", (chunk) => {
      output += chunk;
      const match = output.match(/http:\/\/localhost:\d+/);
      if (match) resolve(match[0]);
    });
  });
});

after(async () => {
  if (server?.exitCode === null) {
    const closed = once(server, "close");
    server.kill();
    await closed;
  }
});

describe("static hosting contract", () => {
  it("deploys only public files without an install or server build", () => {
    assert.equal(config.framework, null);
    assert.equal(config.outputDirectory, "public");
    assert.equal(config.buildCommand, "");
    assert.equal(config.installCommand, "");
  });

  it("serves every page and referenced local asset under the configured security headers", async () => {
    const pages = (await readdir(new URL("../public", import.meta.url))).filter((name) => name.endsWith(".html"));
    const assets = new Set();
    for (const page of pages) {
      const route = page === "index.html" ? "/" : "/" + page.replace(/\.html$/, "");
      const response = await fetch(origin + route);
      assert.equal(response.status, 200, route);
      assert.match(response.headers.get("content-type"), /text\/html/);
      for (const [key, value] of Object.entries(headers)) assert.equal(response.headers.get(key), value, key);
      const html = await response.text();
      assert.doesNotMatch(html, /\son\w+\s*=/i, "no inline event handlers");
      assert.doesNotMatch(html, /<script\b(?![^>]*\bsrc=)/i, "no inline scripts");
      assert.doesNotMatch(html, /<input\b[^>]*\bname\s*=/i, "credentials must not be submitted if JS fails");
      for (const [, value] of html.matchAll(/(?:href|src)="(\/[^"]*)"/g)) assets.add(value);
      assert.doesNotMatch(html, /(?:href|src)="https?:/i, "no remote tracking images or scripts");
    }
    for (const asset of assets) {
      const response = await fetch(origin + asset);
      assert.equal(response.status, 200, asset);
      if (asset.endsWith(".js")) assert.match(response.headers.get("content-type"), /javascript/);
    }
  });

  it("uses clean URLs, returns proper errors and hides archived files", async () => {
    for (const [route, target] of [["/login.html?next=x", "/login?next=x"], ["/dashboard/", "/dashboard"], ["/index.html", "/"]]) {
      const response = await fetch(origin + route, { redirect: "manual" });
      assert.equal(response.status, 308);
      assert.equal(response.headers.get("location"), target);
    }
    for (const route of ["/missing", "/legacy/main.py", "/legacy/key.key", "/users.csv", "/..%5Clegacy%5Cmain.py"]) {
      const response = await fetch(origin + route);
      assert.equal(response.status, 404, route);
      assert.match(await response.text(), /Page not found/i);
    }
    assert.equal((await fetch(origin + "/%E0%A4%A")).status, 400);
    assert.equal((await fetch(origin + "/", { method: "POST" })).status, 405);
    const head = await fetch(origin + "/", { method: "HEAD" });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), "");
    assert.equal((await fetch(origin + "/")).status, 200);
  });
});
