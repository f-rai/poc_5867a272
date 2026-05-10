// Minimal two-origin static file server for the PoC.
//
//   victim   -> http://127.0.0.1:8001
//   attacker -> http://localhost:8002
//
// (We use 127.0.0.1 vs localhost so the two pages live on different
//  browser-origins, which is exactly the cross-origin condition the SDK
//  is supposed to defend against.)

const http = require("node:http");
const fs   = require("node:fs");
const path = require("node:path");

function serve(rootDir, port, label) {
  http.createServer((req, res) => {
    let urlPath = decodeURIComponent(req.url.split("?")[0]);
    if (urlPath === "/" || urlPath === "") urlPath = "/index.html";
    const filePath = path.join(rootDir, urlPath);

    // Block path traversal.
    if (!filePath.startsWith(path.resolve(rootDir))) {
      res.writeHead(403); return res.end("forbidden");
    }

    fs.readFile(filePath, (err, buf) => {
      if (err) {
        res.writeHead(404, { "Content-Type": "text/plain" });
        return res.end(`not found: ${urlPath}`);
      }
      const ext = path.extname(filePath).toLowerCase();
      const types = {
        ".html": "text/html; charset=utf-8",
        ".js":   "text/javascript; charset=utf-8",
        ".mjs":  "text/javascript; charset=utf-8",
        ".css":  "text/css; charset=utf-8",
        ".json": "application/json; charset=utf-8",
      };
      // No COOP/COEP/X-Frame-Options; we want the iframe attack to work.
      res.writeHead(200, {
        "Content-Type": types[ext] || "application/octet-stream",
        "Cache-Control": "no-store",
      });
      res.end(buf);
    });
  }).listen(port, "0.0.0.0", () => {
    console.log(`[${label}] http://127.0.0.1:${port}/  (also http://localhost:${port}/)`);
  });
}

serve(path.join(__dirname, "victim"),   8001, "victim  ");
serve(path.join(__dirname, "attacker"), 8002, "attacker");

console.log(`
Open these URLs in the same browser, ideally with DevTools open in both:

  Victim   :  http://127.0.0.1:8001/
  Attacker :  http://localhost:8002/

Then press the buttons on the attacker page.
`);
