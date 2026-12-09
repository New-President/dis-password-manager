// Zero-dependency static dev server that mimics the Vercel config:
//  - serves ./public
//  - clean URLs (/login -> public/login.html, /login.html -> 308 /login)
//  - sends the same security headers as vercel.json
// Usage: node scripts/dev-server.mjs [port]   (default 3000, or $PORT)
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const publicDir = path.join(root, "public");
const vercel = JSON.parse(fs.readFileSync(path.join(root, "vercel.json"), "utf8"));
const securityHeaders = Object.fromEntries(
  (vercel.headers?.[0]?.headers ?? []).map((h) => [h.key, h.value])
);
const port = Number(process.argv[2] || process.env.PORT || 3000);

const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
};

function resolveFile(urlPath) {
  const clean = path.normalize(decodeURIComponent(urlPath)).replace(/^([/\\])+/, "");
  const candidate = path.join(publicDir, clean);
  if (candidate !== publicDir && !candidate.startsWith(publicDir + path.sep)) return null;
  const tries = [candidate, candidate + ".html", path.join(candidate, "index.html")];
  for (const file of tries) {
    try {
      if (fs.statSync(file).isFile()) return file;
    } catch (_) {
      /* keep looking */
    }
  }
  return null;
}

const server = http.createServer((req, res) => {
  for (const [k, v] of Object.entries(securityHeaders)) res.setHeader(k, v);
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, { Allow: "GET, HEAD" });
    return res.end();
  }
  let url;
  try {
    url = new URL(req.url, "http://localhost");
    decodeURIComponent(url.pathname);
  } catch (_) {
    res.writeHead(400);
    return res.end("Bad Request");
  }
  let pathname = url.pathname;

  // cleanUrls: strip .html / index, trailingSlash: false
  if (pathname.endsWith(".html") || (pathname.length > 1 && pathname.endsWith("/"))) {
    let target = pathname.replace(/\/$/, "").replace(/\.html$/, "");
    if (target.endsWith("/index")) target = target.slice(0, -"/index".length);
    res.writeHead(308, { Location: (target || "/") + url.search });
    return res.end();
  }

  const file = resolveFile(pathname);
  if (!file) {
    const notFound = resolveFile("/404");
    res.writeHead(404, { "Content-Type": types[".html"] });
    if (req.method === "HEAD") return res.end();
    return res.end(notFound ? fs.readFileSync(notFound) : "404 Not Found");
  }
  res.writeHead(200, {
    "Content-Type": types[path.extname(file)] || "application/octet-stream",
    "Cache-Control": "no-store",
  });
  if (req.method === "HEAD") return res.end();
  fs.createReadStream(file).pipe(res);
});

server.listen(port, () => {
  console.log(`DIS Password Manager dev server: http://localhost:${server.address().port}`);
});
