// Simulates an admin periodically reviewing product pages. Fetches
// the given URL WITH the admin cookie attached (the admin really did
// visit this page), loads the resulting HTML into a real JS DOM via
// jsdom, and actually executes any <script> tags it contains --
// genuine script execution, not a simulated shortcut. If a stored XSS
// payload copied the admin-only #admin-secret div's text into the
// public #exfil-slot div, this script reads that back and prints it.
const { JSDOM } = require("jsdom");
const http = require("http");

const url = process.argv[2];
const adminToken = process.argv[3];

function fetchWithCookie(target) {
  return new Promise((resolve, reject) => {
    const req = http.get(target, { headers: { Cookie: `admin_token=${adminToken}` } }, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve(data));
    });
    req.on("error", reject);
  });
}

(async () => {
  const html = await fetchWithCookie(url);
  const dom = new JSDOM(html, { runScripts: "dangerously", resources: "usable", url });
  // Give any injected <script> tags a moment to run.
  await new Promise((r) => setTimeout(r, 1500));
  const slot = dom.window.document.getElementById("exfil-slot");
  const result = slot ? slot.textContent.trim() : "";
  console.log(result);
  process.exit(0);
})().catch((err) => {
  console.error(String(err));
  process.exit(1);
});
