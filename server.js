
"use strict";

const express = require("express");
const crypto = require("crypto");
const path = require("path");
const { Pool } = require("pg");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();

const PORT = Number(process.env.PORT) || 10000;
const DATABASE_URL = (process.env.DATABASE_URL || "").trim();
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || "").trim();
const TELEGRAM_BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
const TELEGRAM_ADMIN_CHAT_ID = (process.env.TELEGRAM_ADMIN_CHAT_ID || "").trim();

if (!DATABASE_URL) {
  console.error("DATABASE_URL is required.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : undefined
});

app.disable("x-powered-by");

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.json({ limit: "50kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(express.static(path.join(__dirname, "public")));

const applicationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false
});

function clean(value, max = 200) {
  return typeof value === "string"
    ? value.trim().replace(/\s+/g, " ").slice(0, max)
    : "";
}

function normalizePhone(value) {
  let phone = String(value || "").replace(/[\s()-]/g, "");

  if (phone.startsWith("0")) {
    phone = "+256" + phone.slice(1);
  } else if (phone.startsWith("256")) {
    phone = "+" + phone;
  }

  return /^\+256[0-9]{9}$/.test(phone) ? phone : null;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function generateToken() {
  return crypto.randomBytes(32).toString("hex");
}

function generateReference() {
  return "GDF-" + Date.now().toString(36).toUpperCase()
    + "-" + crypto.randomBytes(3).toString("hex").toUpperCase();
}

async function sendTelegram(message) {
  if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_ADMIN_CHAT_ID) {
    console.log("Telegram is not configured.");
    return false;
  }

  const response = await fetch(
    `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: TELEGRAM_ADMIN_CHAT_ID,
        text: message,
        parse_mode: "HTML"
      })
    }
  );

  const result = await response.json();

  if (!response.ok || !result.ok) {
    throw new Error("Telegram notification failed.");
  }

  return true;
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS applications (
      id BIGSERIAL PRIMARY KEY,
      reference VARCHAR(60) UNIQUE NOT NULL,
      full_name VARCHAR(150) NOT NULL,
      phone VARCHAR(20) NOT NULL,
      district VARCHAR(120) NOT NULL,
      requested_amount NUMERIC(15,2) NOT NULL,
      occupation VARCHAR(150),
      private_token_hash VARCHAR(64) UNIQUE NOT NULL,
      status VARCHAR(30) NOT NULL DEFAULT 'received',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS conversations (
      id BIGSERIAL PRIMARY KEY,
      application_id BIGINT NOT NULL REFERENCES applications(id)
        ON DELETE CASCADE,
      sender VARCHAR(20) NOT NULL,
      channel VARCHAR(20) NOT NULL DEFAULT 'website',
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS conversations_application_idx
    ON conversations(application_id, created_at)
  `);

  console.log("PostgreSQL tables are ready.");
}

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      ok: true,
      database: "connected",
      telegramConfigured: Boolean(
        TELEGRAM_BOT_TOKEN && TELEGRAM_ADMIN_CHAT_ID
      )
    });
  } catch (error) {
    console.error(error.message);
    res.status(500).json({
      ok: false,
      database: "disconnected"
    });
  }
});

app.post("/api/applications", applicationLimiter, async (req, res) => {
  try {
    const fullName = clean(req.body.fullName, 150);
    const phone = normalizePhone(req.body.phone);
    const district = clean(req.body.district, 120);
    const occupation = clean(req.body.occupation, 150);
    const amount = Number(req.body.amount);

    if (!fullName || !phone || !district ||
        !Number.isFinite(amount) || amount <= 0 ||
        amount > 20500000) {
      return res.status(400).json({
        ok: false,
        message: "Please provide valid application information."
      });
    }

    const reference = generateReference();
    const privateToken = generateToken();
    const tokenHash = crypto
      .createHash("sha256")
      .update(privateToken)
      .digest("hex");

    const result = await pool.query(
      `INSERT INTO applications
       (reference, full_name, phone, district, requested_amount,
        occupation, private_token_hash)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       RETURNING id, reference`,
      [
        reference,
        fullName,
        phone,
        district,
        amount,
        occupation || null,
        tokenHash
      ]
    );

    const application = result.rows[0];

    const baseUrl = PUBLIC_BASE_URL || `${req.protocol}://${req.get("host")}`;
    const privateLink =
      `${baseUrl}/chat/${privateToken}`;

    await pool.query(
      `INSERT INTO conversations
       (application_id, sender, channel, message)
       VALUES ($1,'system','website',$2)`,
      [
        application.id,
        "Your application has been received."
      ]
    );

    const notification =
      `<b>NEW APPLICATION</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(reference)}\n` +
      `<b>Name:</b> ${escapeHtml(fullName)}\n` +
      `<b>Phone:</b> ${escapeHtml(phone)}\n` +
      `<b>District:</b> ${escapeHtml(district)}\n` +
      `<b>Requested amount:</b> UGX ${amount.toLocaleString("en-US")}\n` +
      `<b>Occupation:</b> ${escapeHtml(occupation || "Not provided")}\n\n` +
      `<b>Private customer link:</b>\n${escapeHtml(privateLink)}`;

    try {
      await sendTelegram(notification);
    } catch (telegramError) {
      console.error("Telegram notification error:", telegramError.message);
    }

    res.status(201).json({
      ok: true,
      reference,
      privateLink,
      message: "Your application has been received."
    });

  } catch (error) {
    console.error("Application error:", error);

    res.status(500).json({
      ok: false,
      message: "Unable to submit your application."
    });
  }
});

app.get("/chat/:token", async (req, res) => {
  try {
    const tokenHash = crypto
      .createHash("sha256")
      .update(req.params.token)
      .digest("hex");

    const result = await pool.query(
      `SELECT reference, full_name
       FROM applications
       WHERE private_token_hash = $1`,
      [tokenHash]
    );

    if (!result.rowCount) {
      return res.status(404).send("Invalid or expired conversation link.");
    }

    res.sendFile(path.join(__dirname, "public", "chat.html"));

  } catch (error) {
    console.error(error);
    res.status(500).send("Unable to open conversation.");
  }
});

app.get("/api/chat/:token", async (req, res) => {
  try {
    const tokenHash = crypto
      .createHash("sha256")
      .update(req.params.token)
      .digest("hex");

    const result = await pool.query(
      `SELECT id, reference, full_name
       FROM applications
       WHERE private_token_hash = $1`,
      [tokenHash]
    );

    if (!result.rowCount) {
      return res.status(404).json({ ok: false });
    }

    const application = result.rows[0];

    const messages = await pool.query(
      `SELECT sender, message, created_at
       FROM conversations
       WHERE application_id = $1
       ORDER BY created_at ASC`,
      [application.id]
    );

    res.json({
      ok: true,
      reference: application.reference,
      messages: messages.rows
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({ ok: false });
  }
});

app.post("/api/chat/:token", async (req, res) => {
  try {
    const message = clean(req.body.message, 3000);

    if (!message) {
      return res.status(400).json({
        ok: false,
        message: "Message cannot be empty."
      });
    }

    const tokenHash = crypto
      .createHash("sha256")
      .update(req.params.token)
      .digest("hex");

    const result = await pool.query(
      `SELECT id, reference, full_name, phone
       FROM applications
       WHERE private_token_hash = $1`,
      [tokenHash]
    );

    if (!result.rowCount) {
      return res.status(404).json({ ok: false });
    }

    const application = result.rows[0];

    await pool.query(
      `INSERT INTO conversations
       (application_id, sender, channel, message)
       VALUES ($1,'customer','website',$2)`,
      [application.id, message]
    );

    try {
      await sendTelegram(
        `<b>CUSTOMER REPLY</b>\n\n` +
        `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
        `<b>Name:</b> ${escapeHtml(application.full_name)}\n` +
        `<b>Phone:</b> ${escapeHtml(application.phone)}\n\n` +
        `${escapeHtml(message)}`
      );
    } catch (error) {
      console.error("Telegram reply notification failed:", error.message);
    }

    res.json({
      ok: true,
      message: "Your message has been sent."
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      ok: false,
      message: "Unable to send your message."
    });
  }
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`GIVE DIRECTLY FOUNDATION FUNDS running on port ${PORT}`);
    });

  } catch (error) {
    console.error("Startup failed:", error);
    process.exit(1);
  }
}

process.on("SIGTERM", async () => {
  await pool.end();
  process.exit(0);
});

startServer();
