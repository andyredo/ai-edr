// Sentinel Browser Sensor: Manifest V3 background (service worker in Chromium, event page in Firefox).
// Talks only to the local agent through native messaging host "com.sentinel.browser".
// No network access, no remote code, no content scripts.

const api = globalThis.browser ?? globalThis.chrome;
const HOST = "com.sentinel.browser";
const PROTOCOL = 1;
const MAX_BUFFER = 500;           // events kept while the host is unreachable
const INVENTORY_PERIOD_MIN = 60;

const DEFAULT_POLICY = {
  enabled: true,
  url_mode: "domain",
  hash_salt: "",
  report_navigation: true,
  report_downloads: true,
  report_extensions: true,
};

let policy = { ...DEFAULT_POLICY };
let port = null;
let buffer = [];
let backoffMs = 1000;
let reconnectTimer = null;

// ---------- browser identification ----------
function browserName() {
  const ua = navigator.userAgent;
  if (typeof browser !== "undefined" && ua.includes("Firefox")) return "firefox";
  if (ua.includes("Edg/")) return "edge";
  return "chrome";
}
const BROWSER = browserName();

// ---------- policy ----------
async function loadPolicy() {
  try {
    const managed = await api.storage.managed.get(null);
    policy = { ...DEFAULT_POLICY, ...managed };
  } catch (_) {
    policy = { ...DEFAULT_POLICY }; // no managed storage: defaults (privacy-preserving url_mode=domain)
  }
}
api.storage.onChanged.addListener((_changes, area) => { if (area === "managed") loadPolicy(); });

// ---------- URL privacy ----------
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function parseUrl(raw) {
  try { return new URL(raw); } catch (_) { return null; }
}

/** Returns {url, domain} according to policy.url_mode. */
async function shapeUrl(raw) {
  const u = parseUrl(raw);
  if (!u) return { url: "", domain: "" };
  const domain = u.hostname;
  switch (policy.url_mode) {
    case "full":
      return { url: raw, domain };
    case "hash":
      return { url: "sha256:" + (await sha256Hex((policy.hash_salt || "") + raw)), domain };
    case "domain":
    default:
      return { url: u.protocol + "//" + u.host, domain };
  }
}

function isReportable(raw) {
  const u = parseUrl(raw);
  return !!u && (u.protocol === "http:" || u.protocol === "https:" || u.protocol === "ftp:" || u.protocol === "file:");
}

// ---------- native messaging transport ----------
function connect() {
  if (port || !policy.enabled) return;
  try {
    port = api.runtime.connectNative(HOST);
  } catch (e) {
    port = null;
    scheduleReconnect();
    return;
  }
  port.onMessage.addListener(onHostMessage);
  port.onDisconnect.addListener(() => {
    port = null;
    scheduleReconnect();
  });
  // hello first, then flush buffered events
  post({
    type: "hello",
    v: PROTOCOL,
    browser: BROWSER,
    browser_version: (navigator.userAgent.match(/(Firefox|Edg|Chrome)\/([\d.]+)/) || [])[2] || "",
    ext_version: api.runtime.getManifest().version,
    ext_id: api.runtime.id,
  });
  const pending = buffer;
  buffer = [];
  for (const m of pending) post(m);
  backoffMs = 1000;
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connect();
  }, backoffMs);
  backoffMs = Math.min(backoffMs * 2, 60000);
}

function post(msg) {
  if (port) {
    try { port.postMessage(msg); return; } catch (_) { port = null; scheduleReconnect(); }
  }
  if (msg.type === "event") {
    buffer.push(msg);
    if (buffer.length > MAX_BUFFER) buffer.shift(); // drop oldest
  }
}

function onHostMessage(msg) {
  // Host replies are advisory. {type:"ping"} -> {type:"pong"}; {type:"inventory_request"} forces an inventory.
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "ping") post({ type: "pong", v: PROTOCOL });
  else if (msg.type === "inventory_request") sendInventory();
}

/** Wraps a class-specific payload into the envelope understood by the agent. */
function emit(partial) {
  if (!policy.enabled) return;
  post({
    type: "event",
    v: PROTOCOL,
    event: { time: new Date().toISOString(), class: "browser_activity", severity: 0, ...partial },
  });
}

// ---------- navigation ----------
api.webNavigation.onCommitted.addListener(async (d) => {
  if (!policy.report_navigation || d.frameId !== 0 || !isReportable(d.url)) return;
  const { url, domain } = await shapeUrl(d.url);
  emit({
    activity: "navigate",
    browser: { browser: BROWSER, url, domain, tab_id: d.tabId },
    navigation: { transition_type: d.transitionType, transition_qualifiers: d.transitionQualifiers || [] },
  });
});

// ---------- downloads ----------
const DANGEROUS = new Set(["file", "url", "content", "uncommon", "host", "unwanted", "accepted"]);

async function reportDownload(item) {
  if (!policy.report_downloads) return;
  const src = await shapeUrl(item.finalUrl || item.url);
  const ref = item.referrer ? await shapeUrl(item.referrer) : { url: "", domain: "" };
  emit({
    activity: "download",
    severity: DANGEROUS.has(item.danger) ? 2 : 0,
    browser: { browser: BROWSER, url: src.url, domain: src.domain },
    file: { path: item.filename || "", size: item.fileSize >= 0 ? item.fileSize : 0 },
    download: {
      id: item.id,
      mime: item.mime || "",
      danger: item.danger || "safe",
      state: item.state,
      referrer: ref.url,
      referrer_domain: ref.domain,
      error: item.error || "",
    },
  });
}

api.downloads.onChanged.addListener(async (delta) => {
  if (!delta.state || (delta.state.current !== "complete" && delta.state.current !== "interrupted")) return;
  try {
    const [item] = await api.downloads.search({ id: delta.id });
    if (item) await reportDownload(item);
  } catch (_) { /* ignore */ }
});

// ---------- extension inventory ----------
function extFields(info) {
  return {
    extension_id: info.id,
    extension_name: info.name,
    permissions: [...(info.permissions || []), ...(info.hostPermissions || [])],
    version: info.version,
    enabled: info.enabled,
    install_type: info.installType, // admin | development | normal | sideload | other
    may_disable: info.mayDisable,
  };
}

function isSelf(info) { return info.id === api.runtime.id; }

function reportExtension(change, info) {
  if (!policy.report_extensions) return;
  const dev = info.installType === "development" || info.installType === "sideload";
  emit({
    activity: "extension_install",
    severity: dev ? 1 : 0,
    browser: { browser: BROWSER, ...extFields(info), change },
  });
}

async function sendInventory() {
  if (!policy.report_extensions) return;
  try {
    const all = await api.management.getAll();
    post({
      type: "inventory",
      v: PROTOCOL,
      time: new Date().toISOString(),
      browser: BROWSER,
      extensions: all.filter((e) => e.type === "extension" && !isSelf(e)).map(extFields),
    });
  } catch (_) { /* ignore */ }
}

api.management.onInstalled.addListener((i) => { if (!isSelf(i)) reportExtension("install", i); });
api.management.onUninstalled.addListener((i) => { if (!isSelf(i)) reportExtension("uninstall", { ...i, permissions: [], hostPermissions: [] }); });
api.management.onEnabled.addListener((i) => { if (!isSelf(i)) reportExtension("enable", i); });
api.management.onDisabled.addListener((i) => { if (!isSelf(i)) reportExtension("disable", i); });

// ---------- lifecycle ----------
api.alarms.create("sentinel-inventory", { periodInMinutes: INVENTORY_PERIOD_MIN });
api.alarms.onAlarm.addListener((a) => {
  if (a.name === "sentinel-inventory") { connect(); sendInventory(); }
});

async function init() {
  await loadPolicy();
  connect();
  sendInventory();
}
api.runtime.onStartup.addListener(init);
api.runtime.onInstalled.addListener(init);
init();
