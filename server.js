const express = require("express");
const http = require("http");
const cors = require("cors");
const { Server } = require("socket.io");
const Database = require("better-sqlite3");

const PORT = Number(process.env.PORT || 4000);
const ORIGIN = process.env.CORS_ORIGIN || "http://localhost:5173";
const DB_PATH = process.env.DB_PATH || "./page-tracker.db";

const ROLE_PASSWORDS = {
  admin: process.env.ADMIN_PASSWORD || "admin-demo",
  design: process.env.DESIGN_PASSWORD || "design-demo",
  press: process.env.PRESS_PASSWORD || "pressroom",
};

const WEEKDAY_LABELS = ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"];

const DEFAULT_USERS = [
  { username: "GaryV", firstName: "Gary", role: "admin" },
  { username: "AlecJ", firstName: "Alec", role: "admin" },
  { username: "MattU", firstName: "Matt", role: "admin" },
  { username: "AmandaJ", firstName: "Amanda", role: "admin" },
  { username: "EllisG", firstName: "Ellis", role: "admin" },
  { username: "ChrisS", firstName: "Chris", role: "design" },
  { username: "RayJ", firstName: "Ray", role: "design" },
  { username: "LeslieS", firstName: "Leslie", role: "design" },
  { username: "CathieE", firstName: "Cathie", role: "design" },
  { username: "DeanL", firstName: "Dean", role: "design" },
  { username: "PressRoom", firstName: "Press Room", role: "press" },
];

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

function nowIso() { return new Date().toISOString(); }
function makeEditionId() { return `ed_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`; }
function makePageId(editionId, label) { return `${editionId}-${label}`; }

function safeUserForClient(row) {
  return { username: row.username, firstName: row.first_name, role: row.role, isActive: !!row.is_active };
}

function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      username TEXT PRIMARY KEY,
      first_name TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin','design','press')),
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      created_by TEXT
    );

    CREATE TABLE IF NOT EXISTS editions (
      id TEXT PRIMARY KEY,
      paper TEXT NOT NULL,
      edition TEXT NOT NULL,
      production_date TEXT NOT NULL,
      created_at TEXT NOT NULL,
      created_by TEXT NOT NULL,
      created_by_first_name TEXT,
      UNIQUE(paper, edition, production_date)
    );

    CREATE TABLE IF NOT EXISTS edition_sections (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      edition_id TEXT NOT NULL,
      letter TEXT NOT NULL,
      page_count INTEGER NOT NULL,
      sort_order INTEGER NOT NULL,
      FOREIGN KEY (edition_id) REFERENCES editions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS pages (
      id TEXT PRIMARY KEY,
      edition_id TEXT NOT NULL,
      label TEXT NOT NULL,
      section TEXT NOT NULL,
      num INTEGER NOT NULL,
      sent_at TEXT,
      sent_by TEXT,
      received_at TEXT,
      received_by TEXT,
      FOREIGN KEY (edition_id) REFERENCES editions(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_editions_date ON editions(production_date);
    CREATE INDEX IF NOT EXISTS idx_pages_edition ON pages(edition_id);
  `);

  const insertUser = db.prepare(`
    INSERT INTO users (username, first_name, role, is_active, created_by)
    VALUES (@username, @first_name, @role, 1, @created_by)
    ON CONFLICT(username) DO NOTHING
  `);

  const tx = db.transaction(() => {
    for (const u of DEFAULT_USERS) {
      insertUser.run({ username: u.username, first_name: u.firstName, role: u.role, created_by: "seed" });
    }
  });
  tx();
}

function getAllowedSectionLettersForPaperAndDate(paper, dateStr) {
  const d = new Date(`${dateStr}T12:00:00`);
  const isSaturday = d.getDay() === 6;
  if (!isSaturday) return ["A", "B"];
  return paper === "Malone Telegram" ? ["A", "B", "C"] : ["A", "B", "C", "D", "E", "G"];
}

function fetchEditionWithPages(editionId) {
  const edition = db.prepare(`
    SELECT id, paper, edition, production_date as date, created_at, created_by, created_by_first_name
    FROM editions WHERE id = ?
  `).get(editionId);
  if (!edition) return null;

  const sections = db.prepare(`
    SELECT letter, page_count as count, sort_order
    FROM edition_sections
    WHERE edition_id = ?
    ORDER BY sort_order ASC
  `).all(editionId);

  const pages = db.prepare(`
    SELECT id, label, section, num,
           sent_at as sentAt, sent_by as sentBy,
           received_at as receivedAt, received_by as receivedBy
    FROM pages
    WHERE edition_id = ?
    ORDER BY section ASC, num ASC
  `).all(editionId);

  return { ...edition, sections, pages };
}

function listEditions({ date = null, includePages = false }) {
  let rows;
  if (date && date !== "all") {
    rows = db.prepare(`
      SELECT id, paper, edition, production_date as date, created_at, created_by, created_by_first_name
      FROM editions
      WHERE production_date = ?
      ORDER BY production_date ASC, paper ASC, edition ASC
    `).all(date);
  } else {
    rows = db.prepare(`
      SELECT id, paper, edition, production_date as date, created_at, created_by, created_by_first_name
      FROM editions
      ORDER BY production_date ASC, paper ASC, edition ASC
    `).all();
  }
  if (!includePages) return rows;
  return rows.map(r => fetchEditionWithPages(r.id));
}

function requireAuth(req, res, next) {
  const username = String(req.header("x-username") || "").trim();
  const password = String(req.header("x-password") || "");
  if (!username || !password) return res.status(401).json({ error: "Missing x-username/x-password headers" });

  const user = db.prepare("SELECT username, first_name, role, is_active FROM users WHERE username = ?").get(username);
  if (!user || !user.is_active) return res.status(401).json({ error: "Unknown or inactive user" });

  const expected = ROLE_PASSWORDS[user.role];
  if (password !== expected) return res.status(401).json({ error: "Wrong password for username role" });

  req.authUser = user;
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    const user = req.authUser;
    if (!user) return res.status(401).json({ error: "Not authenticated" });
    if (!roles.includes(user.role)) return res.status(403).json({ error: "Forbidden for role" });
    next();
  };
}

// ---- start ----
initDb();

const app = express();
app.use(cors({ origin: ORIGIN, credentials: true }));
app.use(express.json());

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: ORIGIN, methods: ["GET","POST","PATCH"] } });

app.get("/api/health", (_req, res) => res.json({ ok: true, time: nowIso() }));

app.post("/api/auth/login", (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");

  const user = db.prepare("SELECT username, first_name, role, is_active FROM users WHERE username = ?").get(username);
  if (!user || !user.is_active) return res.status(401).json({ error: "Unknown username" });

  const expected = ROLE_PASSWORDS[user.role];
  if (password !== expected) return res.status(401).json({ error: "Wrong password for that username" });

  res.json({ user: safeUserForClient(user), rolePasswordsAreSharedByRole: true });
});

app.get("/api/bootstrap", requireAuth, (req, res) => {
  const user = req.authUser;
  const users = user.role === "admin"
    ? db.prepare("SELECT username, first_name, role, is_active FROM users ORDER BY role ASC, username ASC").all().map(safeUserForClient)
    : undefined;

  const editions = listEditions({ includePages: true });
  res.json({ user: safeUserForClient(user), editions, users, rolePasswordsAreSharedByRole: true, serverTime: nowIso() });
});

app.get("/api/editions", requireAuth, (req, res) => {
  const date = typeof req.query.date === "string" ? req.query.date : null;
  const includePages = String(req.query.includePages || "0") === "1";
  res.json({ editions: listEditions({ date, includePages }) });
});

app.post("/api/editions", requireAuth, requireRole("admin"), (req, res) => {
  const authUser = req.authUser;
  const paper = String(req.body?.paper || "").trim();
  const productionDate = String(req.body?.date || "").trim();
  const pageCounts = req.body?.pageCounts || {};

  if (!["Watertown Daily Times", "Malone Telegram"].includes(paper)) return res.status(400).json({ error: "Invalid paper" });
  if (!/^\d{4}-\d{2}-\d{2}$/.test(productionDate)) return res.status(400).json({ error: "Invalid date format" });

  const d = new Date(`${productionDate}T12:00:00`);
  const day = d.getDay();
  if (!(day >= 2 && day <= 6)) return res.status(400).json({ error: "Only Tuesday through Saturday editions are allowed" });

  const editionName = WEEKDAY_LABELS[day];
  const letters = getAllowedSectionLettersForPaperAndDate(paper, productionDate);

  const sections = letters.map((letter, idx) => {
    const raw = Number(pageCounts[letter] ?? (letter === "A" ? 12 : letter === "B" ? 10 : 8));
    const count = [6,8,10,12].includes(raw) ? raw : (letter === "A" ? 12 : letter === "B" ? 10 : 8);
    return { letter, count, sortOrder: idx + 1 };
  });

  const id = makeEditionId();
  const createdAt = nowIso();

  const tx = db.transaction(() => {
    db.prepare(`
      INSERT INTO editions (id, paper, edition, production_date, created_at, created_by, created_by_first_name)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(id, paper, editionName, productionDate, createdAt, authUser.username, authUser.first_name);

    const insertSection = db.prepare(`INSERT INTO edition_sections (edition_id, letter, page_count, sort_order) VALUES (?, ?, ?, ?)`);
    const insertPage = db.prepare(`INSERT INTO pages (id, edition_id, label, section, num) VALUES (?, ?, ?, ?, ?)`);

    for (const s of sections) {
      insertSection.run(id, s.letter, s.count, s.sortOrder);
      for (let n = 1; n <= s.count; n++) {
        const label = `${s.letter}${n}`;
        insertPage.run(makePageId(id, label), id, label, s.letter, n);
      }
    }
  });

  try { tx(); }
  catch (e) {
    if (String(e.message || "").includes("UNIQUE")) return res.status(409).json({ error: "That paper/date edition already exists" });
    throw e;
  }

  const edition = fetchEditionWithPages(id);
  io.emit("edition:created", { edition });
  io.emit("edition:updated", { editionId: id, edition });
  res.status(201).json({ edition });
});

app.patch("/api/pages/:pageId/sent", requireAuth, requireRole("admin","design"), (req, res) => {
  const authUser = req.authUser;
  const pageId = String(req.params.pageId);
  const action = String(req.body?.action || "mark");

  const page = db.prepare(`SELECT id, edition_id FROM pages WHERE id = ?`).get(pageId);
  if (!page) return res.status(404).json({ error: "Page not found" });

  if (action === "clear") {
    db.prepare(`UPDATE pages SET sent_at=NULL, sent_by=NULL, received_at=NULL, received_by=NULL WHERE id=?`).run(pageId);
  } else {
    db.prepare(`
      UPDATE pages
      SET sent_at = COALESCE(sent_at, ?),
          sent_by = CASE WHEN sent_at IS NULL THEN ? ELSE sent_by END
      WHERE id = ?
    `).run(nowIso(), authUser.username, pageId);
  }

  const edition = fetchEditionWithPages(page.edition_id);
  io.emit("edition:updated", { editionId: page.edition_id, edition });
  res.json({ edition });
});

app.patch("/api/pages/:pageId/received", requireAuth, requireRole("admin","press"), (req, res) => {
  const authUser = req.authUser;
  const pageId = String(req.params.pageId);
  const action = String(req.body?.action || "mark");

  const page = db.prepare(`SELECT id, edition_id FROM pages WHERE id = ?`).get(pageId);
  if (!page) return res.status(404).json({ error: "Page not found" });

  if (action === "clear") {
    db.prepare(`UPDATE pages SET received_at=NULL, received_by=NULL WHERE id=?`).run(pageId);
  } else {
    db.prepare(`
      UPDATE pages
      SET sent_at = COALESCE(sent_at, ?),
          sent_by = CASE WHEN sent_at IS NULL THEN ? ELSE sent_by END,
          received_at = COALESCE(received_at, ?),
          received_by = CASE WHEN received_at IS NULL THEN ? ELSE received_by END
      WHERE id = ?
    `).run(nowIso(), authUser.username, nowIso(), authUser.username, pageId);
  }

  const edition = fetchEditionWithPages(page.edition_id);
  io.emit("edition:updated", { editionId: page.edition_id, edition });
  res.json({ edition });
});

io.on("connection", (socket) => {
  socket.emit("server:hello", { time: nowIso() });
});

server.listen(PORT, () => {
  console.log(`Page Tracker backend listening on http://localhost:${PORT}`);
  console.log(`CORS origin: ${ORIGIN}`);
});
