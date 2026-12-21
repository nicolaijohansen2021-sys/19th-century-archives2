require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const crypto = require("crypto");
const path = require("path");

const app = express();
const isProd = process.env.NODE_ENV === "production";
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSLMODE === "require" ? { rejectUnauthorized: false } : undefined
});

if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required.");
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error("SESSION_SECRET must be at least 32 characters.");
if (!process.env.DISCORD_CLIENT_ID || !process.env.DISCORD_CLIENT_SECRET || !process.env.DISCORD_REDIRECT_URI) {
  throw new Error("Discord OAuth credentials and redirect URI are required.");
}

app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));
app.use(session({
  store: new PgSession({ pool, tableName: "session", createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: isProd, maxAge: 7 * 24 * 60 * 60 * 1000 }
}));

const schema = \`
CREATE TABLE IF NOT EXISTS discord_notes (
  id BIGSERIAL PRIMARY KEY,
  discord_id TEXT NOT NULL,
  discord_username TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL,
  created_by_id TEXT NOT NULL,
  created_by_username TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS discord_notes_discord_id_idx ON discord_notes(discord_id);
CREATE INDEX IF NOT EXISTS discord_notes_created_at_idx ON discord_notes(created_at DESC);
\`;

function cleanText(value, maxLength) {
  return String(value ?? "").trim().slice(0, maxLength);
}
function safeUser(user) {
  return user ? {
    id: user.id,
    username: user.username,
    global_name: user.global_name,
    avatar: user.avatar
  } : null;
}
function requireDiscord(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "Please sign in with Discord first." });
  next();
}

app.get("/login", (req, res) => {
  if (req.session.user) return res.redirect("/");
  res.type("html").send(\`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Discord Notes · Sign in</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#0b1020;color:#eef2ff;font:16px/1.5 system-ui,sans-serif}
main{width:min(440px,100%);padding:36px;border:1px solid #29334b;border-radius:22px;background:#131b2e;box-shadow:0 24px 80px #0006;text-align:center}
.mark{width:58px;height:58px;margin:0 auto 18px;border-radius:18px;display:grid;place-items:center;background:#5865f2;font-size:28px}
h1{margin:0 0 8px;font-size:28px}p{color:#aab6ce;margin:0 0 24px}
a{display:block;padding:13px 18px;border-radius:12px;background:#5865f2;color:white;text-decoration:none;font-weight:700}
a:hover{background:#4752c4}.small{margin-top:18px;font-size:12px;color:#7f8ba5}
</style></head><body><main><div class="mark">D</div><h1>Discord Notes</h1><p>Sign in to add notes about Discord accounts and read the shared notes.</p>
<a href="/auth/discord">Continue with Discord</a><div class="small">Only signed-in users can access the notes.</div></main></body></html>\`);
});

app.get("/auth/discord", (req, res) => {
  const state = crypto.randomBytes(24).toString("hex");
  req.session.oauthState = state;
  req.session.save(err => {
    if (err) return res.status(500).send("Could not start Discord sign-in.");
    const params = new URLSearchParams({
      client_id: process.env.DISCORD_CLIENT_ID,
      redirect_uri: process.env.DISCORD_REDIRECT_URI,
      response_type: "code",
      scope: "identify",
      state
    });
    res.redirect("https://discord.com/oauth2/authorize?" + params.toString());
  });
});

app.get("/auth/discord/callback", async (req, res) => {
  try {
    if (!req.query.code || !req.query.state || req.query.state !== req.session.oauthState) {
      return res.status(400).send("Discord sign-in could not be verified. Please try again.");
    }
    delete req.session.oauthState;
    const tokenResponse = await fetch("https://discord.com/api/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        client_secret: process.env.DISCORD_CLIENT_SECRET,
        grant_type: "authorization_code",
        code: req.query.code,
        redirect_uri: process.env.DISCORD_REDIRECT_URI
      })
    });
    const token = await tokenResponse.json();
    if (!tokenResponse.ok) throw new Error("Discord token exchange failed.");
    const profileResponse = await fetch("https://discord.com/api/users/@me", {
      headers: { Authorization: "Bearer " + token.access_token }
    });
    const profile = await profileResponse.json();
    if (!profileResponse.ok || !profile.id) throw new Error("Could not read Discord profile.");

    req.session.regenerate(err => {
      if (err) return res.status(500).send("Could not start your session.");
      req.session.user = {
        id: profile.id,
        username: profile.username,
        global_name: profile.global_name,
        avatar: profile.avatar
      };
      req.session.save(saveError => {
        if (saveError) return res.status(500).send("Could not save your session.");
        res.redirect("/");
      });
    });
  } catch (error) {
    console.error("Discord OAuth error:", error);
    res.status(500).send("Discord sign-in failed. Please try again.");
  }
});

app.get("/api/me", (req, res) => res.json({ user: safeUser(req.session.user) }));
app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ ok: true });
  });
});

app.use((req, res, next) => {
  if (req.path === "/login" || req.path.startsWith("/auth/")) return next();
  if (!req.session.user) {
    if (req.path.startsWith("/api/")) return res.status(401).json({ error: "Please sign in with Discord first." });
    return res.redirect("/login");
  }
  next();
});

app.get("/api/notes", requireDiscord, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, discord_id, discord_username, note, created_by_username, created_at FROM discord_notes ORDER BY created_at DESC, id DESC LIMIT 500"
    );
    res.json({ notes: result.rows });
  } catch (error) {
    console.error("Load notes error:", error);
    res.status(500).json({ error: "Could not load notes." });
  }
});

app.post("/api/notes", requireDiscord, async (req, res) => {
  const discordId = cleanText(req.body?.discord_id, 20);
  const discordUsername = cleanText(req.body?.discord_username, 100);
  const note = cleanText(req.body?.note, 5000);
  if (!/^\d{17,20}$/.test(discordId)) {
    return res.status(400).json({ error: "Enter a valid Discord ID containing 17–20 digits." });
  }
  if (!note) return res.status(400).json({ error: "Write a note before saving." });

  try {
    const author = req.session.user.global_name || req.session.user.username || "Discord user";
    const result = await pool.query(
      "INSERT INTO discord_notes(discord_id, discord_username, note, created_by_id, created_by_username) VALUES($1,$2,$3,$4,$5) RETURNING id, discord_id, discord_username, note, created_by_username, created_at",
      [discordId, discordUsername, note, req.session.user.id, author]
    );
    res.status(201).json({ note: result.rows[0] });
  } catch (error) {
    console.error("Save note error:", error);
    res.status(500).json({ error: "Could not save this note." });
  }
});

app.use(express.static(path.join(__dirname, "public"), { index: "index.html" }));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

async function start() {
  await pool.query(schema);
  const port = Number(process.env.PORT) || 3000;
  app.listen(port, () => console.log("Discord Notes is listening on port " + port));
}
start().catch(error => {
  console.error("Could not start Discord Notes:", error);
  process.exit(1);
});
