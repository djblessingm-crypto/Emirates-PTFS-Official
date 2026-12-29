"use strict";
// Emirates PTFS Official website and private staff API.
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
  "chief executive officer": { label: "CEO & Web Owner", dashboard: "/ceo-dashboard.html", fullControl: true, links: [{ label: "CEO Dashboard", href: "/ceo-dashboard.html" }] },
  founder: { label: "CHM Owner", dashboard: "/founder-dashboard.html", links: [{ label: "CHM Owner Dashboard", href: "/founder-dashboard.html" }] },
  staff: { label: "Staff", dashboard: "/staff-dashboard.html", links: [{ label: "Staff Page", href: "/staff-dashboard.html" }] },
  coo: { label: "Chief Operating Officer", dashboard: "/staff-dashboard.html", links: [{ label: "COO Dashboard", href: "/staff-dashboard.html" }] },
  vchm: { label: "CHM", dashboard: "/vchm-dashboard.html", links: [{ label: "CHM Dashboard", href: "/vchm-dashboard.html" }] },
  hr: { label: "Full Management", dashboard: "/hr-dashboard.html", fullControl: true, links: [{ label: "Full Management Dashboard", href: "/hr-dashboard.html" }] }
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
function getStaffAccounts() {
  // The current Render setup may store the generated username-keyed account
  // records in STAFF_PASSWORD_HASHES. Prefer STAFF_ACCOUNTS when present,
  // then accept the same generated structure from STAFF_PASSWORD_HASHES.
  for (const variableName of ["STAFF_ACCOUNTS", "STAFF_PASSWORD_HASHES"]) {
    try {
      const parsed = JSON.parse(process.env[variableName] || "{}");
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
      const entries = Object.values(parsed);
      const isAccountMap = entries.length > 0 && entries.every(account =>
        account && typeof account === "object" &&
        typeof account.role === "string" &&
        typeof account.passwordHash === "string"
      );
      if (isAccountMap) return parsed;
    } catch {
      // Try the next supported variable/format without logging secret data.
    }
  }
  return {};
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

async function getAuthenticatedSession(req) {
  const token = getCookies(req).emirates_ptfs_session;
  const session = await readSession(token);
  if (!session || session.expires < Date.now() || !roles[session.role]) return null;
  return session;
}
function hasFullControl(role) { return ["hr", "chief executive officer"].includes(role); }
function canManageTasks(role) { return ["hr", "chief executive officer", "vchm"].includes(role); }
function canPostAnnouncements(role) { return ["hr", "chief executive officer", "founder", "vchm"].includes(role); }
function canReviewReports(role) { return ["hr", "chief executive officer", "vchm"].includes(role); }
function validId(value) { return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(value || "")); }
async function requireApiSession(req, res, corsHeaders) {
  try {
    const session = await getAuthenticatedSession(req);
    if (!session) { sendJson(res, 401, { error: "Please sign in again." }, corsHeaders); return null; }
    return session;
  } catch (error) {
    console.error("Dashboard session verification failed:", error.message);
    sendJson(res, 503, { error: "Secure session verification is temporarily unavailable." }, corsHeaders);
    return null;
  }
}

function canonicalRole(value) {
  const role = String(value || "").trim().toLowerCase().replace(/[_-]+/g, " ").replace(/\\s+/g, " ");
  const aliases = {
    "ceo": "chief executive officer",
    "chief executive officer": "chief executive officer",
    "ceo & web owner": "chief executive officer",
    "hr": "hr",
    "human resources": "hr",
    "full management": "hr",
    "founder": "founder",
    "chm owner": "founder",
    "vchm": "vchm",
    "vice chm": "vchm",
    "chm": "vchm",
    "coo": "coo",
    "chief operating officer": "coo",
    "staff": "staff"
  };
  return aliases[role] || (roles[role] ? role : null);
}

function verifyPassword(password, stored) {
  if (typeof stored !== "string") return false;
  // New phone-friendly format: pbkdf2$iterations$saltBase64url$hashBase64url
  if (stored.startsWith("pbkdf2$")) {
    const parts = stored.split("$");
    if (parts.length !== 4) return false;
    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations < 200000 || iterations > 1000000) return false;
    const salt = parts[2];
    const hash = parts[3];
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(salt) || !/^[A-Za-z0-9_-]{32,128}$/.test(hash)) return false;
    const expected = Buffer.from(hash, "base64url");
    const actual = crypto.pbkdf2Sync(password, Buffer.from(salt, "base64url"), iterations, expected.length, "sha256");
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  }
  // Existing scrypt format remains supported for older accounts.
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
    return sendJson(res, 200, { status: "online", service: "Emirates PTFS website and staff API" }, corsHeaders);
  }

  if (pathname === "/api/bookings" && req.method === "POST") {
    let input;
    try { input = await readJsonBody(req); }
    catch { return sendJson(res, 400, { error: "Invalid booking request." }, corsHeaders); }
    const flights = { "UAE220": { from: "MCO", to: "DXB" } };
    const flight = flights[String(input.flightCode || "")];
    const robloxUsername = String(input.robloxUsername || "").trim();
    const discordUsername = String(input.discordUsername || "").trim();
    const departureDate = String(input.departureDate || "");
    const departureTime = String(input.departureTime || "");
    const cabinClass = String(input.cabinClass || "");
    const passengerCount = Number(input.passengerCount || 0);
    const notes = String(input.notes || "").trim();
    const dateValid = departureDate.length === 10 && departureDate[4] === "-" && departureDate[7] === "-" && !Number.isNaN(Date.parse(departureDate)) && departureDate >= new Date().toISOString().slice(0, 10);
    const timeValid = departureTime.length === 5 && departureTime[2] === ":" && Number(departureTime.slice(0, 2)) < 24 && Number(departureTime.slice(0, 2)) >= 0 && Number(departureTime.slice(3, 5)) < 60 && Number(departureTime.slice(3, 5)) >= 0;
    const usernameValid = robloxUsername.length >= 3 && robloxUsername.length <= 30 && robloxUsername.split("").every(ch => /[A-Za-z0-9_]/.test(ch));
    if (!flight || String(input.departureAirport || "") !== flight.from || String(input.destinationAirport || "") !== flight.to ||
        !usernameValid || discordUsername.length < 2 || discordUsername.length > 40 ||
        !dateValid || !timeValid || !["Economy", "Business", "First"].includes(cabinClass) ||
        !Number.isInteger(passengerCount) || passengerCount < 1 || passengerCount > 4 || notes.length > 500) {
      return sendJson(res, 400, { error: "Please check the flight, usernames, date, time, cabin class and passenger count." }, corsHeaders);
    }
    if (!supabaseConfig()) return sendJson(res, 503, { error: "Booking storage is not configured yet. Please contact the airline team." }, corsHeaders);
    const bookingReference = "EKPT-" + crypto.randomBytes(4).toString("hex").toUpperCase();
    try {
      const response = await supabaseRequest("bookings", {
        method: "POST", headers: { Prefer: "return=representation" },
        body: JSON.stringify({ booking_reference: bookingReference, flight_code: input.flightCode, departure_airport: flight.from, destination_airport: flight.to, departure_date: departureDate, departure_time: departureTime, cabin_class: cabinClass, passenger_count: passengerCount, roblox_username: robloxUsername, discord_username: discordUsername, notes, status: "pending" })
      });
      const rows = await response.json();
      if (!Array.isArray(rows) || !rows[0]) throw new Error("Booking insert returned no record.");
      return sendJson(res, 201, { ok: true, bookingReference }, corsHeaders);
    } catch (error) {
      console.error("Booking request save failed:", error.message);
      return sendJson(res, 503, { error: "We couldn't save your request. The booking database may need its setup SQL applied." }, corsHeaders);
    }
  }

  if (pathname === "/api/bookings" && req.method === "GET") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    try {
      const response = await supabaseRequest("bookings?select=id,booking_reference,flight_code,departure_airport,destination_airport,departure_date,departure_time,cabin_class,passenger_count,roblox_username,discord_username,notes,status,created_at&order=created_at.desc&limit=200");
      return sendJson(res, 200, { bookings: await response.json(), role: session.role, canManage: ["hr","chief executive officer","founder","vchm"].includes(session.role) }, corsHeaders);
    } catch (error) {
      console.error("Staff bookings load failed:", error.message);
      return sendJson(res, 503, { error: "Unable to load bookings. Check the bookings table setup." }, corsHeaders);
    }
  }

  if (pathname === "/api/bookings/status" && req.method === "POST") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    if (!["hr","chief executive officer","founder","vchm"].includes(session.role)) {
      return sendJson(res, 403, { error: "Your staff role cannot change booking statuses." }, corsHeaders);
    }
    let input;
    try { input = await readJsonBody(req); }
    catch { return sendJson(res, 400, { error: "Invalid request." }, corsHeaders); }
    const id = String(input.id || "");
    const status = String(input.status || "");
    if (!validId(id) || !["pending","confirmed","declined","cancelled"].includes(status)) {
      return sendJson(res, 400, { error: "Invalid booking update." }, corsHeaders);
    }
    try {
      const response = await supabaseRequest("bookings?id=eq." + id, {
        method: "PATCH",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify({ status })
      });
      const rows = await response.json();
      if (!rows.length) return sendJson(res, 404, { error: "Booking not found." }, corsHeaders);
      return sendJson(res, 200, { booking: rows[0] }, corsHeaders);
    } catch (error) {
      console.error("Booking status update failed:", error.message);
      return sendJson(res, 503, { error: "Unable to update this booking." }, corsHeaders);
    }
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
      return sendJson(res, 400, { error: "Enter your assigned staff password." }, corsHeaders);
    }

    // Password-only sign-in: identify the account by checking every stored
    // staff hash. Passwords must be unique; ambiguous matches are rejected.
    let matchedRole = null;
    let matchCount = 0;
    const accounts = getStaffAccounts();
    if (Object.keys(accounts).length) {
      for (const account of Object.values(accounts)) {
        const role = account && canonicalRole(account.role);
        const storedHash = account && (account.passwordHash || account.password_hash || account.hash);
        if (role && verifyPassword(input.password, storedHash)) {
          matchedRole = role;
          matchCount += 1;
        }
      }
    } else {
      // Backwards compatibility for legacy role-based hashes.
      for (const [role, record] of Object.entries(getHashes())) {
        if (roles[role] && verifyPassword(input.password, record)) {
          matchedRole = role;
          matchCount += 1;
        }
      }
    }
    if (matchCount !== 1 || !matchedRole || !roles[matchedRole]) {
      return sendJson(res, 401, { error: "That password was not recognised. Make sure each staff member has a unique password." }, corsHeaders);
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
      "emirates_ptfs_session=" + token,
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
      fullControl: hasFullControl(matchedRole) || Boolean(roleInfo.fullControl),
      links: roleInfo.links
    }, corsHeaders);
  }


  if (pathname === "/api/flight-media" && req.method === "GET") {
    try {
      const response = await supabaseRequest("flight_media?select=id,title,media_url,caption,media_type,posted_by_role,created_at&order=created_at.desc&limit=60");
      return sendJson(res, 200, { items: await response.json() }, corsHeaders);
    } catch (error) {
      console.error("Public flight media load failed:", error.message);
      return sendJson(res, 503, { error: "Flight media is temporarily unavailable." }, corsHeaders);
    }
  }

  if (pathname === "/api/dashboard-data" && req.method === "GET") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    try {
      const role = session.role;
      const taskFilter = role === "hr" || role === "chief executive officer" || role === "founder" || role === "vchm"
        ? "select=*&order=created_at.desc&limit=60"
        : "assigned_role=eq." + encodeURIComponent(role) + "&select=*&order=created_at.desc&limit=60";
      const reportFilter = role === "staff"
        ? "submitted_by_role=eq.staff&select=*&order=created_at.desc&limit=40"
        : "select=*&order=created_at.desc&limit=60";
      const [announcements, tasks, reports, flightMedia] = await Promise.all([
        supabaseRequest("announcements?select=*&order=created_at.desc&limit=30").then(r => r.json()),
        supabaseRequest("tasks?" + taskFilter).then(r => r.json()),
        supabaseRequest("reports?" + reportFilter).then(r => r.json()),
        supabaseRequest("flight_media?select=id,title,media_url,caption,media_type,posted_by_role,created_at&order=created_at.desc&limit=60").then(r => r.json())
      ]);
      return sendJson(res, 200, { announcements, tasks, reports, flightMedia, permissions: {
        manageTasks: canManageTasks(role), postAnnouncements: canPostAnnouncements(role),
        reviewReports: canReviewReports(role), fullControl: hasFullControl(role)
      } }, corsHeaders);
    } catch (error) {
      console.error("Dashboard data load failed:", error.message);
      return sendJson(res, 503, { error: "Unable to load dashboard information. Check the Supabase dashboard tables." }, corsHeaders);
    }
  }

  if (pathname === "/api/tasks" && req.method === "POST") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    if (!canManageTasks(session.role)) return sendJson(res, 403, { error: "You do not have permission to assign tasks." }, corsHeaders);
    let input; try { input = await readJsonBody(req); } catch { return sendJson(res, 400, { error: "Invalid request." }, corsHeaders); }
    const title = String(input.title || "").trim(), description = String(input.description || "").trim(), assignedRole = String(input.assignedRole || "");
    if (!title || title.length > 100 || description.length > 1500 || !roles[assignedRole]) return sendJson(res, 400, { error: "Enter a task title, description and valid assigned role." }, corsHeaders);
    try {
      const response = await supabaseRequest("tasks", { method: "POST", headers: { Prefer: "return=representation" }, body: JSON.stringify({ title, description, assigned_role: assignedRole, status: "not_started", created_by_role: session.role }) });
      return sendJson(res, 201, { task: (await response.json())[0] }, corsHeaders);
    } catch (error) { console.error("Task creation failed:", error.message); return sendJson(res, 503, { error: "Could not save the task." }, corsHeaders); }
  }

  if (pathname === "/api/tasks/status" && req.method === "POST") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    let input; try { input = await readJsonBody(req); } catch { return sendJson(res, 400, { error: "Invalid request." }, corsHeaders); }
    const id = String(input.id || ""), status = String(input.status || "");
    if (!validId(id) || !["not_started", "in_progress", "completed"].includes(status)) return sendJson(res, 400, { error: "Invalid task update." }, corsHeaders);
    const filter = hasFullControl(session.role) ? "id=eq." + id : "id=eq." + id + "&assigned_role=eq." + encodeURIComponent(session.role);
    try {
      const response = await supabaseRequest("tasks?" + filter, { method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify({ status, updated_at: new Date().toISOString() }) });
      const rows = await response.json();
      if (!rows.length) return sendJson(res, 404, { error: "Task not found or not assigned to your role." }, corsHeaders);
      return sendJson(res, 200, { task: rows[0] }, corsHeaders);
    } catch (error) { console.error("Task update failed:", error.message); return sendJson(res, 503, { error: "Could not update the task." }, corsHeaders); }
  }

  if (pathname === "/api/flight-media" && req.method === "POST") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    let input; try { input = await readJsonBody(req); } catch { return sendJson(res, 400, { error: "Invalid request." }, corsHeaders); }
    const title = String(input.title || "").trim(), mediaUrl = String(input.url || "").trim(), caption = String(input.caption || "").trim(), mediaType = String(input.mediaType || "");
    let parsedUrl; try { parsedUrl = new URL(mediaUrl); } catch { return sendJson(res, 400, { error: "Enter a valid public media URL." }, corsHeaders); }
    if (!title || title.length > 100 || caption.length > 500 || mediaUrl.length > 1500 || parsedUrl.protocol !== "https:" || !["image", "video", "link"].includes(mediaType)) return sendJson(res, 400, { error: "Check the title, HTTPS media URL, caption and media type." }, corsHeaders);
    try {
      const response = await supabaseRequest("flight_media", { method: "POST", headers: { Prefer: "return=representation" }, body: JSON.stringify({ title, media_url: mediaUrl, caption, media_type: mediaType, posted_by_role: session.role }) });
      return sendJson(res, 201, { item: (await response.json())[0] }, corsHeaders);
    } catch (error) { console.error("Flight media publish failed:", error.message); return sendJson(res, 503, { error: "Could not publish flight media. Check the flight_media table setup." }, corsHeaders); }
  }

  if (pathname === "/api/reports" && req.method === "POST") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    let input; try { input = await readJsonBody(req); } catch { return sendJson(res, 400, { error: "Invalid request." }, corsHeaders); }
    const title = String(input.title || "").trim(), body = String(input.body || "").trim();
    if (!title || title.length > 100 || !body || body.length > 3000) return sendJson(res, 400, { error: "Enter a report title and details (maximum 3,000 characters)." }, corsHeaders);
    try {
      const response = await supabaseRequest("reports", { method: "POST", headers: { Prefer: "return=representation" }, body: JSON.stringify({ title, body, submitted_by_role: session.role, status: "pending" }) });
      return sendJson(res, 201, { report: (await response.json())[0] }, corsHeaders);
    } catch (error) { console.error("Report submission failed:", error.message); return sendJson(res, 503, { error: "Could not submit the report." }, corsHeaders); }
  }

  if (pathname === "/api/reports/review" && req.method === "POST") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    if (!canReviewReports(session.role)) return sendJson(res, 403, { error: "You cannot review reports." }, corsHeaders);
    let input; try { input = await readJsonBody(req); } catch { return sendJson(res, 400, { error: "Invalid request." }, corsHeaders); }
    const id = String(input.id || ""), status = String(input.status || "");
    if (!validId(id) || !["approved", "revision_requested"].includes(status)) return sendJson(res, 400, { error: "Invalid report review." }, corsHeaders);
    try {
      const response = await supabaseRequest("reports?id=eq." + id, { method: "PATCH", headers: { Prefer: "return=representation" }, body: JSON.stringify({ status, reviewed_by_role: session.role, reviewed_at: new Date().toISOString() }) });
      const rows = await response.json();
      if (!rows.length) return sendJson(res, 404, { error: "Report not found." }, corsHeaders);
      return sendJson(res, 200, { report: rows[0] }, corsHeaders);
    } catch (error) { console.error("Report review failed:", error.message); return sendJson(res, 503, { error: "Could not review the report." }, corsHeaders); }
  }

  if (pathname === "/api/announcements" && req.method === "POST") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    if (!canPostAnnouncements(session.role)) return sendJson(res, 403, { error: "You cannot publish announcements." }, corsHeaders);
    let input; try { input = await readJsonBody(req); } catch { return sendJson(res, 400, { error: "Invalid request." }, corsHeaders); }
    const title = String(input.title || "").trim(), body = String(input.body || "").trim();
    if (!title || title.length > 100 || !body || body.length > 2000) return sendJson(res, 400, { error: "Enter an announcement title and message." }, corsHeaders);
    try {
      const response = await supabaseRequest("announcements", { method: "POST", headers: { Prefer: "return=representation" }, body: JSON.stringify({ title, body, created_by_role: session.role }) });
      return sendJson(res, 201, { announcement: (await response.json())[0] }, corsHeaders);
    } catch (error) { console.error("Announcement creation failed:", error.message); return sendJson(res, 503, { error: "Could not publish the announcement." }, corsHeaders); }
  }

  if (pathname.startsWith("/api/") && req.method === "DELETE") {
    const session = await requireApiSession(req, res, corsHeaders);
    if (!session) return;
    if (!hasFullControl(session.role)) return sendJson(res, 403, { error: "You do not have permission to delete shared records." }, corsHeaders);
    const mediaMatch = pathname.match(/^\/api\/flight-media\/([0-9a-f-]{36})$/i);
    if (mediaMatch && validId(mediaMatch[1])) {
      try { await supabaseRequest("flight_media?id=eq." + mediaMatch[1], { method: "DELETE" }); return sendJson(res, 200, { ok: true }, corsHeaders); }
      catch (error) { console.error("Flight media deletion failed:", error.message); return sendJson(res, 503, { error: "Could not delete flight media." }, corsHeaders); }
    }
    const match = pathname.match(/^\/api\/(announcements|tasks|reports)\/([0-9a-f-]{36})$/i);
    if (!match || !validId(match[2])) return sendJson(res, 404, { error: "Record not found." }, corsHeaders);
    try {
      await supabaseRequest(match[1] + "?id=eq." + match[2], { method: "DELETE" });
      return sendJson(res, 200, { ok: true }, corsHeaders);
    } catch (error) { console.error("Record deletion failed:", error.message); return sendJson(res, 503, { error: "Could not delete the record." }, corsHeaders); }
  }

  if (pathname === "/api/me" && req.method === "GET") {
    const token = getCookies(req).emirates_ptfs_session;
    let session;
    try { session = await readSession(token); }
    catch { return sendJson(res, 503, { error: "Secure session verification is temporarily unavailable." }, corsHeaders); }
    if (!session || session.expires < Date.now()) {
      if (token) { try { await deleteSession(token); } catch {} }
      return sendJson(res, 401, { error: "Not signed in." }, corsHeaders);
    }
    const roleInfo = roles[session.role];
    if (!roleInfo) return sendJson(res, 401, { error: "Not signed in." }, corsHeaders);
    return sendJson(res, 200, {
      role: session.role,
      roleLabel: roleInfo.label,
      dashboard: roleInfo.dashboard,
      fullControl: hasFullControl(session.role) || Boolean(roleInfo.fullControl),
      links: roleInfo.links
    }, corsHeaders);
  }

  if (pathname === "/api/logout" && req.method === "POST") {
    const token = getCookies(req).emirates_ptfs_session;
    if (token) { try { await deleteSession(token); } catch { return sendJson(res, 503, { error: "Unable to end the secure session. Please try again." }, corsHeaders); } }
    res.setHeader("Set-Cookie", "emirates_ptfs_session=; HttpOnly; SameSite=None; Path=/; Max-Age=0; Secure");
    return sendJson(res, 200, { ok: true }, corsHeaders);
  }

  if (pathname.startsWith("/api/")) {
    return sendJson(res, 404, { error: "API route not found." }, corsHeaders);
  }

  if (req.method === "GET" || req.method === "HEAD") {
    // Temporary booking-only public mode: keep the booking flow and staff workspace available,
    // while routing all other legacy public pages back to the booking form.
    if (pathname === "/" || pathname === "/index.html") {
      res.writeHead(302, { Location: "/booking.html", "Cache-Control": "no-store" });
      return res.end();
    }
    const bookingModePages = new Set([
      "/booking.html", "/schedule.html", "/staff-login.html",
      "/ceo-dashboard.html", "/founder-dashboard.html", "/staff-dashboard.html",
      "/vchm-dashboard.html", "/hr-dashboard.html"
    ]);
    if (pathname.toLowerCase().endsWith(".html") && !bookingModePages.has(pathname)) {
      res.writeHead(302, { Location: "/booking.html", "Cache-Control": "no-store" });
      return res.end();
    }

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
      const token = getCookies(req).emirates_ptfs_session;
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
      const roleMatches = session.role === requiredRole || (pathname === "/staff-dashboard.html" && session.role === "coo");
      if (!roleMatches && !hasFullControl(session.role)) {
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
  console.error("Emirates PTFS server failed to bind:", error);
  process.exit(1);
});

server.listen(PORT, "0.0.0.0", () => {
  console.log("Emirates PTFS website and staff API listening on port " + PORT);
});
