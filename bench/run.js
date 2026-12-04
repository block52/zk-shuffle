// Serves bench/web and runs the prover in Chrome: node run.js [rounds]
// Needs playwright-core (npm install in this folder) and Google Chrome.
const http = require("http"), fs = require("fs"), path = require("path");
const { chromium } = require("playwright-core");
const root = path.join(__dirname, "web");
const types = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm", ".bin": "application/octet-stream" };
const server = http.createServer((req, res) => {
  const file = path.join(root, decodeURIComponent(req.url.split("?")[0]).replace(/^\/$/, "/index.html"));
  if (!file.startsWith(root) || !fs.existsSync(file)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { "content-type": types[path.extname(file)] || "application/octet-stream", "content-length": fs.statSync(file).size });
  fs.createReadStream(file).pipe(res);
});
server.listen(0, "127.0.0.1", async () => {
  const url = `http://127.0.0.1:${server.address().port}/?rounds=${process.argv[2] || 3}`;
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: "chrome" });
  const page = await browser.newPage();
  page.on("console", (m) => console.error("[page]", m.text()));
  page.on("pageerror", (e) => console.error("[pageerror]", e.message));
  await page.goto(url);
  const result = await page.waitForFunction(() => window.RESULT, null, { timeout: 30 * 60 * 1000, polling: 1000 });
  console.log(JSON.stringify(await result.jsonValue(), null, 2));
  await browser.close();
  server.close();
});
