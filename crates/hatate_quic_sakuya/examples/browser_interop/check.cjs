// Node.js 22+ and Firefox with WebTransport and WebDriver BiDi.
// node check.cjs /path/to/browser_interop
// Set FIREFOX to select a Firefox executable. The page pins the certificate.
"use strict";

const {spawn} = require("node:child_process");
const {once} = require("node:events");
const {mkdtempSync, rmSync} = require("node:fs");
const {tmpdir} = require("node:os");
const {join} = require("node:path");
const {createInterface} = require("node:readline");

if (process.argv.length !== 3 || !globalThis.WebSocket) {
  console.error("layer=app usage: node check.cjs /path/to/browser_interop (Node.js 22+)");
  process.exit(2);
}

const children = [];
const stopped = Promise.withResolvers();
let stage = "starting server";
let socket;
let selected;
let profile;

function start(command, args, marker) {
  const child = spawn(command, args, {stdio: ["ignore", "pipe", "pipe"]});
  children.push(child);
  child.on("error", stopped.reject);
  child.on("exit", (code, signal) =>
    stopped.reject(new Error(`${command} exited early (${signal ?? code})`)));
  const ready = Promise.withResolvers();
  for (const stream of [child.stdout, child.stderr]) {
    createInterface({input: stream}).on("line", line => {
      console.log(line);
      const match = marker.exec(line);
      if (match) ready.resolve(match[1]);
      if (child === children[0] && line.startsWith("[wt] selected=")) selected = line;
    });
  }
  return ready.promise;
}

async function stop(child) {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
  const exit = once(child, "exit");
  child.kill();
  const force = setTimeout(() => child.kill("SIGKILL"), 3000);
  await exit;
  clearTimeout(force);
}

let id = 0;
function command(method, params) {
  stage = method;
  return new Promise((resolve, reject) => {
    socket.onmessage = event => {
      const message = JSON.parse(event.data);
      if (message.id !== id) return;
      if (message.type === "success") resolve(message.result);
      else reject(new Error(JSON.stringify(message)));
    };
    socket.send(JSON.stringify({id: ++id, method, params}));
  });
}

async function check() {
  const url = await start(process.argv[2],
    ["--http-listen", "127.0.0.1:0", "--quic-listen", "127.0.0.1:0"],
    /^\[http\] (http:\/\/127\.0\.0\.1:\d+\/)/);
  stage = "starting Firefox";
  profile = mkdtempSync(join(tmpdir(), "hatate-firefox-"));
  const endpoint = await start(process.env.FIREFOX || "firefox",
    ["-headless", "-no-remote", "-profile", profile, "--remote-debugging-port", "0", "about:blank"],
    /WebDriver BiDi listening on (ws:\/\/(?:127\.0\.0\.1|localhost|\[::1\]):\d+)/);
  stage = "connecting to Firefox";
  socket = new WebSocket(endpoint + "/session");
  socket.onerror = () => stopped.reject(new Error("Firefox control connection failed"));
  socket.onclose = () => stopped.reject(new Error("Firefox control connection closed"));
  await once(socket, "open");
  const {capabilities} = await command("session.new", {capabilities: {}});
  console.log(`browser=${capabilities.browserName} version=${capabilities.browserVersion}`);
  const {context} = await command("browsingContext.create", {type: "tab"});
  await command("browsingContext.navigate", {context, url, wait: "complete"});
  // One cold run of the console's byte, FIN, datagram and peer-close assertions.
  const response = await command("script.evaluate", {
    target: {context}, awaitPromise: true,
    expression: `(async () => {
      await document.getElementById("all").onclick();
      return JSON.stringify({
        log: document.getElementById("log").textContent,
        states: Array.from(document.querySelectorAll("#checks td[data-state]"), td => td.dataset.state)
      });
    })()`
  });
  if (response.type !== "success") throw new Error(JSON.stringify(response));
  const {log, states} = JSON.parse(response.result.value);
  console.log(log);
  if (states.length !== 6 || !states.every(state => state === "ok"))
    throw new Error(`browser checks failed: ${JSON.stringify(states)}`);
  if (!selected) throw new Error("server did not report the selected WebTransport dialect");
  return selected;
}

async function main() {
  for (const signal of ["SIGINT", "SIGTERM"])
    process.once(signal, () => stopped.reject(new Error(signal)));
  const timer = setTimeout(() => stopped.reject(new Error("90 s deadline expired")), 90000);
  try {
    return await Promise.race([check(), stopped.promise]);
  } finally {
    clearTimeout(timer);
    socket?.close();
    await Promise.all(children.map(stop));
    if (profile) rmSync(profile, {recursive: true, force: true});
  }
}

main().then(result => console.log("PASS Firefox WebTransport 6/6", result)).catch(error => {
  console.error(`layer=app stage=${stage}`, error);
  process.exitCode = 1;
});
