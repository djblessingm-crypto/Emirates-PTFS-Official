"use strict";
// Etihad Airways PTFS website and private staff API.
// Password hashes must remain in Render environment variables.
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number(process.env.PORT || 3000);
const ORIGIN = (process.env.ALLOWED_ORIGIN || "").replace(/\/$/, "");
const SESSION_TTL = 8 * 60 * 60 * 1000;
const SITE_ROOT = path.resolve(__dirname, "..");
const sessions = new Map();
const attempts = new Map();

const roles = {
  "chief executive officer": { label: "Chief Executive Officer", dashboard: "/ceo-dashboard.html", links: [{ label: "CEO Dashboard", href: "/ceo-dashboard.html" }] },
  founder: { label: "Founder", dashboard: "/founder-dashboard.html", links: [{ label: "Founder Dashboard", href: "/founder-dashboard.html" }] },
  staff: { label: "Staff", dashboard: "/staff-dashboard.html", links: [{ label: "Staff Page", href: "/staff-dashboard.html" }] },
  vchm: { label: "VCHM", dashboard: "/vchm-dashboard.html", links: [{ label: "VCHM Dashboard", href: "/vchm-dashboard.html" }] },
  hr: { label: "HR & Web Owner", dashboard: "/hr-dashboard.html", fullControl: true, links: [{ label: "HR & Web Owner Dashboard", href: "/hr-dashboard.html" }] }
};

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".mp4": "video/mp4",
  ".webm": "video/webm",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf"
};

function sendJson(res, status, data, headers = {}) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Frame-Options": "SAMEORIGIN",
    ...headers
  });
  res.end(JSON.stringify(data));
}

function getCookies(req) {
  return Object.fromEntries((req.headers.cookie || "")
    .split(";")
    .map(part => part.trim().split("="))
    .filter(parts => parts.length === 2));
}

function getHashes() {
  try { return JSON.parse(process.env.STAFF_PASSWORD_HASHES || "{}"); }
  catch { return {}; }
}

function supabaseConfig() {
  const url = String(process.env.SUPABASE_URL || "").replace(/\/$/, "");
  const key = process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  return url && key ? { url, key } : null;
}
async function supabaseRequest(pathname, options = {}) {
  const config = supabaseConfig();
  if (!config) throw new Error("Supabase server credentials are not configured.");
  const response = await fetch(config.url + "/rest/v1/" + pathname, {
    ...options,
    headers: { apikey: config.key, "Content-Type": "application/json", ...options.headers }
  });
  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    console.error("Supabase session storage error:", response.status, detail.slice(0, 500));
    throw new Error("Secure session storage is temporarily unavailable.");
  }
  return response;
}
function hashSessionToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}
async function createSession(token, role, expires) {
  if (!supabaseConfig()) { sessions.set(token, { role, expires }); return; }
  await supabaseRequest("staff_sessions", {
    method: "POST", headers: { Prefer: "return=minimal" },
    body: JSON.stringify({ token_hash: hashSessionToken(token), role, expires_at: new Date(expires).toISOString() })
  });
}
async function readSession(token) {
  if (!token) return null;
  if (!supabaseConfig()) return sessions.get(token) || null;
  const query = "staff_sessions?token_hash=eq." + hashSessionToken(token) + "&select=role,expires_at&limit=1";
  const response = await supabaseRequest(query, { method: "GET" });
  const rows = await response.json();
  if (!Array.isArray(rows) || !rows[0]) return null;
  return { role: rows[0].role, expires: Date.parse(rows[0].expires_at) };
}
async function deleteSession(token) {
  if (!token) return;
  if (!supabaseConfig()) { sessions.delete(token); return; }
  await supabaseRequest("staff_sessions?token_hash=eq." + hashSessionToken(token), { method: "DELETE" });
}

function verifyPassword(password, stored) {
  if (typeof stored !== "string") return false;
  const [salt, hash] = stored.split(":");
  if (!salt || !hash || !/^[a-f0-9]+$/i.test(hash)) return false;
  const expected = Buffer.from(hash, "hex");
  if (!expected.length) return false;
  const actual = crypto.scryptSync(password, salt, expected.length);
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

function isRateLimited(ip) {
  const now = Date.now();
  let entry = attempts.get(ip);
  if (!entry || now > entry.until) entry = { count: 0, until: now + 10 * 60 * 1000 };
  entry.count += 1;
  attempts.set(ip, entry);
  return entry.count > 8;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", chunk => {
      data += chunk;
      if (data.length > 4096) {
        reject(new Error("Request too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      try { resolve(JSON.parse(data || "{}")); }
      catch { reject(new Error("Invalid JSON")); }
    });
    req.on("error", reject);
  });
}

function serveWebsite(req, res, pathname) {
  let decoded;
  try { decoded = decodeURIComponent(pathname); }
  catch { return sendJson(res, 400, { error: "Invalid path." }); }

  if (decoded.includes("\\") || decoded.split("/").some(part => part === "..")) {
    return sendJson(res, 400, { error: "Invalid path." });
  }

  const relativePath = decoded === "/" ? "index.html" : decoded.replace(/^\/+/, "");
  const filePath = path.resolve(SITE_ROOT, relativePath);

  if (!filePath.startsWith(SITE_ROOT + path.sep) || filePath.startsWith(path.join(SITE_ROOT, "backend") + path.sep)) {
    return sendJson(res, 404, { error: "Not found." });
  }

  fs.stat(filePath, (statError, stat) => {
    if (statError || !stat.isFile()) {
      const notFoundPath = path.join(SITE_ROOT, "404.html");
      fs.readFile(notFoundPath, "utf8", (notFoundError, page) => {
        if (notFoundError) return sendJson(res, 404, { error: "Page not found." });
        res.writeHead(404, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "strict-origin-when-cross-origin",
          "X-Frame-Options": "SAMEORIGIN"
        });
        if (req.method === "HEAD") return res.end();
        res.end(page);
      });
      return;
    }

    const headers = {
      "Content-Type": mimeTypes[path.extname(filePath).toLowerCase()] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin-when-cross-origin",
      "X-Frame-Options": "SAMEORIGIN",
      "Cache-Control": path.extname(filePath).toLowerCase() === ".html" ? "no-cache" : "public, max-age=3600"
    };
    res.writeHead(200, headers);
    if (req.method === "HEAD") return res.end();

    const stream = fs.createReadStream(filePath);
    stream.on("error", () => {
      if (!res.headersSent) sendJson(res, 500, { error: "Unable to load this page." });
      else res.destroy();
    });
    stream.pipe(res);
  });
}

const server = http.createServer(async (req, res) => {
  const requestUrl = new URL(req.url, "http://localhost");
  const pathname = requestUrl.pathname;
  const origin = req.headers.origin;

  const forwardedProto = String(req.headers["x-forwarded-proto"] || "https").split(",")[0].trim();
  const sameOrigin = Boolean(origin && req.headers.host && origin === forwardedProto + "://" + req.headers.host);
  if (ORIGIN && origin && origin !== ORIGIN && !sameOrigin) {
    return sendJson(res, 403, { error: "Origin not allowed." });
  }

  const corsHeaders = ORIGIN ? {
    "Access-Control-Allow-Origin": ORIGIN,
    "Access-Control-Allow-Credentials": "true",
    "Vary": "Origin"
  } : {};

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      ...corsHeaders,
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    });
    return res.end();
  }

  if (pathname === "/api/health" && req.method === "GET") {
    return sendJson(res, 200, { status: "online", service: "Etihad website and staff API" }, corsHeaders);
  }

  if (pathname === "/api/login" && req.method === "POST") {
    const ip = req.socket.remoteAddress || "unknown";
    if (isRateLimited(ip)) {
      return sendJson(res, 429, { error: "Too many attempts. Please wait before trying again." }, corsHeaders);
    }

    let input;
    try { input = await readJsonBody(req); }
    catch { return sendJson(res, 400, { error: "Invalid request." }, corsHeaders); }

    if (typeof input.password !== "string" || input.password.length < 8 || input.password.length > 120) {
      return sendJson(res, 400, { error: "Enter your assigned password." }, corsHeaders);
    }

    let matchedRole = null;
    for (const [role, record] of Object.entries(getHashes())) {
      if (verifyPassword(input.password, record)) matchedRole = role;
    }

    if (!matchedRole || !roles[matchedRole]) {
      return sendJson(res, 401, { error: "That access password was not recognised." }, corsHeaders);
    }

    const token = crypto.randomBytes(32).toString("base64url");
    try {
      await createSession(token, matchedRole, Date.now() + SESSION_TTL);
    } catch (error) {
      // Log the safe error message (never credentials) so missing configuration
      // and Supabase permission/API failures can be diagnosed from Render.
      console.error("Staff session creation failed:", error && error.message ? error.message : "Unknown error", "Cause:", error && error.cause ? { code: error.cause.code, message: error.cause.message } : "No underlying cause reported");
      return sendJson(res, 503, { error: "Secure sign-in is temporarily unavailable. Please try again later." }, corsHeaders);
    }
    res.setHeader("Set-Cookie", [
      "etihad_session=" + token,
      "HttpOnly",
      "SameSite=None",
      "Path=/",
      "Max-Age=28800",
      "Secure"
    ].join("; "));

    const roleInfo = roles[matchedRole];
    return sendJson(res, 200, {
      role: matchedRole,
      roleLabel: roleInfo.label,
      dashboard: roleInfo.dashboard,
      fullControl: Boolean(roleInfo.fullControl),
      links: roleInfo.links
    }, corsHeaders);
  }

  if (pathname === "/api/me" && req.method === "GET") {
    const token = getCookies(req).etihad_session;
    let session;
    try { session = await readSession(token); }
    catch { return sendJson(res, 503, { error: "Secure session verification is temporarily unavailable." }, corsHeaders); }
    if (!session || session.expires < Date.now()) {
      if (token) { try { await deleteSession(token); } catch {} }
      return sendJson(res, 401, { error: "Not signed in." }, corsHeaders);
    }
    const roleInfo = roles[session.role];
    return sendJson(res, 200, {
      role: session.role,
      roleLabel: roleInfo.label,
      dashboard: roleInfo.dashboard,
      fullControl: Boolean(roleInfo.fullControl),
      links: roleInfo.links
    }, corsHeaders);
  }

  if (pathname === "/api/logout" && req.method === "POST") {
    const token = getCookies(req).etihad_session;
    if (token) { try { await deleteSession(token); } catch { return sendJson(res, 503, { error: "Unable to end the secure session. Please try again." }, corsHeaders); } }
    res.setHeader("Set-Cookie", "etihad_session=; HttpOnly; SameSite=None; Path=/; Max-Age=0; Secure");
    return sendJson(res, 200, { ok: true }, corsHeaders);
  }

  if (pathname.startsWith("/api/")) {
    return sendJson(res, 404, { error: "API route not found." }, corsHeaders);
  }

  if (req.method === "GET" || req.method === "HEAD") {
    // Protect staff dashboard HTML before it is sent to the browser.
    const dashboardRoles = {
      "/ceo-dashboard.html": "chief executive officer",
      "/founder-dashboard.html": "founder",
      "/staff-dashboard.html": "staff",
      "/vchm-dashboard.html": "vchm",
      "/hr-dashboard.html": "hr"
    };
    const requiredRole = dashboardRoles[pathname];
    if (requiredRole) {
      const token = getCookies(req).etihad_session;
      let session;
      try { session = await readSession(token); }
      catch { return sendJson(res, 503, { error: "Secure session verification is temporarily unavailable." }); }
      if (!session || session.expires < Date.now()) {
        if (token) { try { await deleteSession(token); } catch {} }
        res.writeHead(302, {
          Location: "/staff-login.html",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff"
        });
        return res.end();
      }

      // HR & Web Owner has owner-level access to every staff dashboard.
      if (session.role !== requiredRole && session.role !== "hr") {
        const ownDashboard = roles[session.role]?.dashboard || "/staff-login.html";
        res.writeHead(302, {
          Location: ownDashboard,
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff"
        });
        return res.end();
      }
    }

    return serveWebsite(req, res, pathname);
  }

  return sendJson(res, 404, { error: "Not found." }, corsHeaders);
});

setInterval(() => {
  const now = Date.now();
  for (const [token, session] of sessions) {
    if (session.expires < now) sessions.delete(token);
  }
  for (const [ip, attempt] of attempts) {
    if (attempt.until < now) attempts.delete(ip);
  }
}, 60000).unref();

server.on("error", error => {
  console.error("Etihad server failed to bind:", error);
  process.exit(1);
});

server.listen(PORT, "0.0.0.0", () => {
  console.log("Etihad website and staff API listening on port " + PORT);
});
