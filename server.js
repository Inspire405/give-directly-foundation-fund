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
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || "").trim().replace(/\/$/, "");

const TELEGRAM_BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
const TELEGRAM_ADMIN_CHAT_ID = (process.env.TELEGRAM_ADMIN_CHAT_ID || "").trim();
const TELEGRAM_WEBHOOK_SECRET = (process.env.TELEGRAM_WEBHOOK_SECRET || "").trim();

const ADMIN_SECRET = (process.env.ADMIN_SECRET || "").trim();
const ENCRYPTION_KEY_HEX = (process.env.BOT_TOKEN_ENCRYPTION_KEY || "").trim();

if (!DATABASE_URL) {
  console.error("DATABASE_URL is required.");
  process.exit(1);
}

/* ADMIN_SECRET MUST BE 12–24 DIGITS ONLY */

if (!/^\d{12,24}$/.test(ADMIN_SECRET)) {
  console.error("ADMIN_SECRET must contain 12 to 24 digits only.");
  process.exit(1);
}

if (!/^[a-fA-F0-9]{64}$/.test(ENCRYPTION_KEY_HEX)) {
  console.error("BOT_TOKEN_ENCRYPTION_KEY must be exactly 64 hexadecimal characters.");
  process.exit(1);
}

const ENCRYPTION_KEY = Buffer.from(ENCRYPTION_KEY_HEX, "hex");

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : undefined
});

const activeApplications = new Map();
const replyDrafts = new Map();
/* Key: `${applicationId}:${gate}` -> { decision: 'pending' | 'accepted' | 'rejected', updatedAt } */
const gateDecisions = new Map();

const PAYMENT_METHOD_START_MESSAGE =
  "PAYMENT METHOD SELECTION\n\n" +
  "Kindly select your preferred mobile money network for payment of the applicable activation fee.\n\n" +
  "1. MTN Mobile Money\n" +
  "2. Airtel Money";

app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "50kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

const PUBLIC_DIR = path.join(__dirname, "public");

app.use(express.static(PUBLIC_DIR));

const applicationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false
});

const messageLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false
});

const imageLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false
});

const ALLOWED_IMAGE_TYPES = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/webp": "webp"
};

/* BASIC HELPERS */

function clean(value, max = 200) {
  return typeof value === "string"
    ? value.trim().replace(/\s+/g, " ").slice(0, max)
    : "";
}

function cleanMessage(value, max = 10000) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function normalizePaymentChoice(text) {
  const normalized = String(text || "").trim().toLowerCase();
  if (normalized === "1. mtn mobile money" || normalized === "mtn mobile money") {
    return "1. MTN Mobile Money";
  }
  if (normalized === "2. airtel money" || normalized === "airtel money") {
    return "2. Airtel Money";
  }
  return null;
}

function isPaymentSelectionChoice(text) {
  return Boolean(normalizePaymentChoice(text));
}

function normalizePhone(value) {
  let phone = String(value || "").replace(/[\s()-]/g, "");

  if (phone.startsWith("0")) phone = "+256" + phone.slice(1);
  else if (phone.startsWith("256")) phone = "+" + phone;

  return /^\+256[0-9]{9}$/.test(phone) ? phone : null;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function generateToken() {
  return crypto.randomBytes(32).toString("hex");
}

function generateReference() {
  return "GDF-" +
    Date.now().toString(36).toUpperCase() +
    "-" +
    crypto.randomBytes(3).toString("hex").toUpperCase();
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;

  const first = Buffer.from(a);
  const second = Buffer.from(b);

  return first.length === second.length &&
    crypto.timingSafeEqual(first, second);
}

function setGateDecision(applicationId, gate, decision) {
  gateDecisions.set(`${applicationId}:${gate}`, {
    decision,
    updatedAt: Date.now()
  });
}

function getGateDecision(applicationId, gate) {
  const entry = gateDecisions.get(`${applicationId}:${gate}`);
  return entry ? entry.decision : "pending";
}

/* ENCRYPTION */

function encryptBotToken(token) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", ENCRYPTION_KEY, iv);

  const encrypted = Buffer.concat([
    cipher.update(token, "utf8"),
    cipher.final()
  ]);

  const tag = cipher.getAuthTag();

  return [
    iv.toString("hex"),
    tag.toString("hex"),
    encrypted.toString("hex")
  ].join(":");
}

function decryptBotToken(value) {
  const parts = String(value || "").split(":");

  if (parts.length !== 3) {
    throw new Error("Invalid encrypted bot token.");
  }

  const iv = Buffer.from(parts[0], "hex");
  const tag = Buffer.from(parts[1], "hex");
  const encrypted = Buffer.from(parts[2], "hex");

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    ENCRYPTION_KEY,
    iv
  );

  decipher.setAuthTag(tag);

  return Buffer.concat([
    decipher.update(encrypted),
    decipher.final()
  ]).toString("utf8");
}

/* TELEGRAM HELPERS */

async function botRequest(botToken, method, payload = {}) {
  const response = await fetch(
    `https://api.telegram.org/bot${botToken}/${method}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }
  );

  const result = await response.json();

  if (!response.ok || !result.ok) {
    throw new Error(result.description || "Telegram request failed.");
  }

  return result.result;
}

async function telegram(method, payload = {}) {
  if (!TELEGRAM_BOT_TOKEN) {
    throw new Error("Main Telegram bot is not configured.");
  }

  return botRequest(TELEGRAM_BOT_TOKEN, method, payload);
}

async function sendWithBot(bot, message, extra = {}) {
  if (!bot || !bot.token || !bot.chatId) {
    throw new Error("Telegram recipient is not configured.");
  }

  return botRequest(bot.token, "sendMessage", {
    chat_id: bot.chatId,
    text: message,
    parse_mode: "HTML",
    ...extra
  });
}

async function sendPhotoWithBot(bot, buffer, mimeType, caption, extra = {}) {
  if (!bot || !bot.token || !bot.chatId) {
    throw new Error("Telegram recipient is not configured.");
  }

  const extension = ALLOWED_IMAGE_TYPES[mimeType];

  if (!extension) throw new Error("Unsupported image type.");

  const form = new FormData();

  form.append("chat_id", bot.chatId);
  form.append(
    "photo",
    new Blob([buffer], { type: mimeType }),
    `applicant-photo.${extension}`
  );

  if (caption) form.append("caption", caption.slice(0, 1024));

  if (extra.reply_markup) {
    form.append("reply_markup", JSON.stringify(extra.reply_markup));
  }

  const response = await fetch(
    `https://api.telegram.org/bot${bot.token}/sendPhoto`,
    {
      method: "POST",
      body: form
    }
  );

  const result = await response.json();

  if (!response.ok || !result.ok) {
    throw new Error(result.description || "Telegram photo upload failed.");
  }

  return result.result;
}

async function getApplicationBot(application) {
  if (application.promoter_id) {
    const result = await pool.query(
      `SELECT bot_token_encrypted, chat_id
       FROM gdf_promoters
       WHERE id = $1 AND active = TRUE`,
      [application.promoter_id]
    );

    if (!result.rowCount) {
      throw new Error("The assigned promoter is unavailable.");
    }

    return {
      token: decryptBotToken(result.rows[0].bot_token_encrypted),
      chatId: String(result.rows[0].chat_id),
      promoterId: application.promoter_id
    };
  }

  if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_ADMIN_CHAT_ID) {
    throw new Error("Main Telegram bot is not configured.");
  }

  return {
    token: TELEGRAM_BOT_TOKEN,
    chatId: TELEGRAM_ADMIN_CHAT_ID,
    promoterId: null
  };
}

async function resolvePromoterId(referralCode) {
  if (!referralCode) return null;

  const promoter = await pool.query(
    `SELECT id FROM gdf_promoters
     WHERE referral_code = $1 AND active = TRUE`,
    [referralCode]
  );

  if (!promoter.rowCount) {
    throw new Error("This referral link is invalid or inactive.");
  }

  return promoter.rows[0].id;
}

async function hasApplicantChosenPaymentMethod(applicationId) {
  const chosen = await pool.query(
    `SELECT message
     FROM gdf_conversations
     WHERE application_id = $1 AND sender = 'customer'`,
    [applicationId]
  );

  return chosen.rows.some((row) => isPaymentSelectionChoice(row.message));
}

async function removePaymentMethodPrompt(applicationId) {
  await pool.query(
    `DELETE FROM gdf_conversations
     WHERE application_id = $1
       AND sender = 'admin'
       AND message LIKE 'PAYMENT METHOD SELECTION%'`,
    [applicationId]
  );
}

async function ensurePaymentMethodOpeningMessage(applicationId) {
  const alreadyChosen = await hasApplicantChosenPaymentMethod(applicationId);
  if (alreadyChosen) {
    await removePaymentMethodPrompt(applicationId);
    return;
  }

  const existing = await pool.query(
    `SELECT id FROM gdf_conversations
     WHERE application_id = $1 AND message = $2
     LIMIT 1`,
    [applicationId, PAYMENT_METHOD_START_MESSAGE]
  );

  if (!existing.rowCount) {
    await pool.query(
      `INSERT INTO gdf_conversations
       (application_id, sender, channel, message)
       VALUES ($1,'admin','website',$2)`,
      [applicationId, PAYMENT_METHOD_START_MESSAGE]
    );
  }
}

/* DATABASE */

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS gdf_applications (
      id UUID PRIMARY KEY,
      reference VARCHAR(60) UNIQUE NOT NULL,
      full_name VARCHAR(150),
      phone VARCHAR(20),
      district VARCHAR(120),
      requested_amount NUMERIC(15,2),
      occupation VARCHAR(150),
      private_token_hash VARCHAR(64) UNIQUE NOT NULL,
      status VARCHAR(30) NOT NULL DEFAULT 'received',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS gdf_conversations (
      id BIGSERIAL PRIMARY KEY,
      application_id UUID NOT NULL
        REFERENCES gdf_applications(id) ON DELETE CASCADE,
      sender VARCHAR(20) NOT NULL,
      channel VARCHAR(20) NOT NULL DEFAULT 'website',
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  const columns = [
    ["details_review_status", "VARCHAR(30)"],
    ["purpose_review_status", "VARCHAR(30)"],
    ["second_stage_status", "VARCHAR(30)"],
    ["age", "INTEGER"],
    ["email", "VARCHAR(200)"],
    ["current_job", "VARCHAR(150)"],
    ["current_location", "VARCHAR(150)"],
    ["language", "VARCHAR(10) NOT NULL DEFAULT 'en'"],
    ["purpose", "VARCHAR(100)"],
    ["promoter_id", "UUID"],
    ["requested_amount", "NUMERIC(15,2)"]
  ];

  for (const [name, type] of columns) {
    await pool.query(
      `ALTER TABLE gdf_applications ADD COLUMN IF NOT EXISTS ${name} ${type}`
    );
  }

  await pool.query(`
    ALTER TABLE gdf_applications
    ALTER COLUMN full_name DROP NOT NULL,
    ALTER COLUMN phone DROP NOT NULL,
    ALTER COLUMN district DROP NOT NULL,
    ALTER COLUMN requested_amount DROP NOT NULL
  `);

  await pool.query(`
    ALTER TABLE gdf_conversations
    ADD COLUMN IF NOT EXISTS media_type VARCHAR(30),
    ADD COLUMN IF NOT EXISTS media_file_id TEXT,
    ADD COLUMN IF NOT EXISTS media_mime_type VARCHAR(100),
    ADD COLUMN IF NOT EXISTS media_file_name VARCHAR(255)
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS gdf_promoters (
      id UUID PRIMARY KEY,
      name VARCHAR(150) NOT NULL,
      referral_code VARCHAR(30) UNIQUE NOT NULL,
      bot_token_encrypted TEXT NOT NULL,
      chat_id VARCHAR(100) NOT NULL,
      webhook_id VARCHAR(80) UNIQUE NOT NULL,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS gdf_promoter_invites (
      id UUID PRIMARY KEY,
      token_hash VARCHAR(64) UNIQUE NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS gdf_conversations_application_idx
    ON gdf_conversations(application_id, created_at)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS gdf_applications_promoter_idx
    ON gdf_applications(promoter_id)
  `);

  console.log("Database tables and promoter system are ready.");
}

/* PROMOTER WEBHOOK SECURITY */

function promoterWebhookSecret(webhookId) {
  return crypto
    .createHmac("sha256", ENCRYPTION_KEY)
    .update(webhookId)
    .digest("hex")
    .slice(0, 40);
}

async function registerPromoterWebhook(promoter) {
  if (!PUBLIC_BASE_URL) return;

  const token = decryptBotToken(promoter.bot_token_encrypted);

  await botRequest(token, "setWebhook", {
    url: `${PUBLIC_BASE_URL}/telegram/promoter/${promoter.webhook_id}`,
    secret_token: promoterWebhookSecret(promoter.webhook_id),
    allowed_updates: ["message", "callback_query"]
  });
}

async function registerTelegramWebhook() {
  if (!TELEGRAM_BOT_TOKEN || !PUBLIC_BASE_URL) return;

  const payload = {
    url: `${PUBLIC_BASE_URL}/telegram/webhook`,
    allowed_updates: ["message", "callback_query"]
  };

  if (TELEGRAM_WEBHOOK_SECRET) {
    payload.secret_token = TELEGRAM_WEBHOOK_SECRET;
  }

  try {
    await telegram("setWebhook", payload);
    console.log("Main Telegram webhook registered.");
  } catch (error) {
    console.error("Main webhook registration failed:", error.message);
  }
}

async function registerAllPromoterWebhooks() {
  if (!PUBLIC_BASE_URL) return;

  const result = await pool.query(
    `SELECT id, bot_token_encrypted, webhook_id
     FROM gdf_promoters
     WHERE active = TRUE`
  );

  for (const promoter of result.rows) {
    try {
      await registerPromoterWebhook(promoter);
    } catch (error) {
      console.error(
        "Promoter webhook registration failed:",
        promoter.id,
        error.message
      );
    }
  }
}

/* ADMIN: GENERATE PROMOTER INVITATION */

app.post("/api/admin/invites", async (req, res) => {
  try {
    const supplied = req.get("X-Admin-Secret") || "";

    if (!safeEqual(supplied, ADMIN_SECRET)) {
      return res.status(401).json({
        ok: false,
        message: "Administrator authorization failed."
      });
    }

    const inviteToken = generateToken();
    const inviteId = crypto.randomUUID();

    await pool.query(
      `INSERT INTO gdf_promoter_invites
       (id, token_hash, expires_at)
       VALUES ($1,$2,NOW() + INTERVAL '24 hours')`,
      [inviteId, hashToken(inviteToken)]
    );

    res.status(201).json({
      ok: true,
      invitationLink:
        `${PUBLIC_BASE_URL}/promoter/register/${inviteToken}`,
      expiresInHours: 24
    });
  } catch (error) {
    console.error("Invite creation error:", error.message);
    res.status(500).json({ ok: false });
  }
});

/* PROMOTER REGISTRATION */

app.post("/api/promoters/register", applicationLimiter, async (req, res) => {
  const client = await pool.connect();

  try {
    const name = clean(req.body.name, 150);
    const botToken = clean(req.body.botToken, 250);
    const chatId = clean(String(req.body.chatId || ""), 100);
    const inviteToken = clean(req.body.inviteToken, 150);

    if (!name || !botToken || !chatId || !inviteToken) {
      return res.status(400).json({
        ok: false,
        message: "Complete all registration fields."
      });
    }

    if (!/^\d+:[A-Za-z0-9_-]{30,}$/.test(botToken)) {
      return res.status(400).json({
        ok: false,
        message: "The Telegram bot token format is invalid."
      });
    }

    const botInfo = await botRequest(botToken, "getMe", {});

    if (!botInfo || !botInfo.id) {
      return res.status(400).json({
        ok: false,
        message: "Unable to verify the Telegram bot."
      });
    }

    await botRequest(botToken, "sendMessage", {
      chat_id: chatId,
      text: "Your promoter Telegram bot has been connected successfully."
    });

    await client.query("BEGIN");

    const invite = await client.query(
      `SELECT id
       FROM gdf_promoter_invites
       WHERE token_hash = $1
         AND used_at IS NULL
         AND expires_at > NOW()
       FOR UPDATE`,
      [hashToken(inviteToken)]
    );

    if (!invite.rowCount) {
      await client.query("ROLLBACK");

      return res.status(400).json({
        ok: false,
        message: "This invitation link is invalid, expired or already used."
      });
    }

    const promoterId = crypto.randomUUID();
    const webhookId = generateToken();
    const referralCode =
      "GDS" + crypto.randomBytes(5).toString("hex").toUpperCase();

    await client.query(
      `INSERT INTO gdf_promoters
       (id, name, referral_code, bot_token_encrypted, chat_id, webhook_id)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [
        promoterId,
        name,
        referralCode,
        encryptBotToken(botToken),
        chatId,
        webhookId
      ]
    );

    await client.query(
      `UPDATE gdf_promoter_invites
       SET used_at = NOW()
       WHERE id = $1`,
      [invite.rows[0].id]
    );

    await client.query("COMMIT");

    const promoter = {
      id: promoterId,
      webhook_id: webhookId,
      bot_token_encrypted: encryptBotToken(botToken)
    };

    try {
      await registerPromoterWebhook(promoter);
    } catch (error) {
      console.error("Promoter webhook setup error:", error.message);
    }

    res.status(201).json({
      ok: true,
      promoterName: name,
      referralCode,
      referralLink: `${PUBLIC_BASE_URL}/?ref=${referralCode}`,
      message: "Promoter registration completed."
    });
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_) {}

    console.error("Promoter registration error:", error.message);

    res.status(500).json({
      ok: false,
      message: "Unable to complete registration. Check the bot token and chat ID."
    });
  } finally {
    client.release();
  }
});

/* HEALTH CHECK */

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    const promoters = await pool.query(
      "SELECT COUNT(*)::int AS total FROM gdf_promoters WHERE active = TRUE"
    );

    res.json({
      ok: true,
      database: "connected",
      projectTables: true,
      gateFlow: ["language", "details", "purpose", "amount", "conversation"],
      photoMessaging: true,
      promoterSystem: true,
      activePromoters: promoters.rows[0].total,
      botTokenEncryption: true,
      mainTelegramConfigured: Boolean(
        TELEGRAM_BOT_TOKEN && TELEGRAM_ADMIN_CHAT_ID
      )
    });
  } catch (error) {
    console.error("Health check error:", error.message);
    res.status(500).json({ ok: false, database: "disconnected" });
  }
});

/* GATE 1: LANGUAGE -> TELEGRAM ACCEPT / REJECT */

app.post("/api/gate/language", applicationLimiter, async (req, res) => {
  let applicationId;

  try {
    const language = req.body.language === "lg" ? "lg" : "en";
    const referralCode = clean(req.body.referralCode || req.body.ref, 30).toUpperCase();

    let promoterId = null;
    if (referralCode) {
      promoterId = await resolvePromoterId(referralCode);
    }

    const existingToken = clean(req.body.token, 128);
    let reference = "";
    let privateToken = existingToken;

    if (existingToken) {
      const existing = await pool.query(
        `SELECT id, reference, promoter_id
         FROM gdf_applications
         WHERE private_token_hash = $1`,
        [hashToken(existingToken)]
      );

      if (existing.rowCount) {
        applicationId = existing.rows[0].id;
        reference = existing.rows[0].reference;
        promoterId = existing.rows[0].promoter_id || promoterId;

        await pool.query(
          `UPDATE gdf_applications
           SET language = $1, promoter_id = COALESCE($2, promoter_id)
           WHERE id = $3`,
          [language, promoterId, applicationId]
        );
      }
    }

    if (!applicationId) {
      applicationId = crypto.randomUUID();
      reference = generateReference();
      privateToken = generateToken();

      await pool.query(
        `INSERT INTO gdf_applications
         (id, reference, private_token_hash, status, language, promoter_id)
         VALUES ($1,$2,$3,'pending_language',$4,$5)`,
        [applicationId, reference, hashToken(privateToken), language, promoterId]
      );
    }

    setGateDecision(applicationId, "language", "pending");

    const bot = await getApplicationBot({ id: applicationId, promoter_id: promoterId });

    await sendWithBot(
      bot,
      `<b>GATE 1 — LANGUAGE REVIEW</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(reference)}\n` +
      `<b>Language:</b> ${language === "lg" ? "Luganda" : "English"}\n\n` +
      `Approve to continue to Applicant Details:`,
      {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "ACCEPT",
              callback_data: `gate:language:accept:${applicationId}`
            },
            {
              text: "REJECT",
              callback_data: `gate:language:reject:${applicationId}`
            }
          ]]
        }
      }
    );

    res.json({
      ok: true,
      gate: "language",
      decision: "pending",
      reference,
      conversationToken: privateToken
    });
  } catch (error) {
    console.error("Language gate error:", error.message);
    res.status(400).json({
      ok: false,
      message: error.message || "Unable to send language step for Telegram review."
    });
  }
});

/* GATE 2: DETAILS -> TELEGRAM ACCEPT / REJECT */

app.post("/api/gate/details", applicationLimiter, async (req, res) => {
  try {
    const token = clean(req.body.token, 128);
    if (!token) {
      return res.status(400).json({
        ok: false,
        message: "Missing application session token."
      });
    }

    const found = await pool.query(
      `SELECT id, reference, language, promoter_id
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(token)]
    );

    if (!found.rowCount) {
      return res.status(404).json({
        ok: false,
        message: "Application session not found."
      });
    }

    const application = found.rows[0];
    const fullName = clean(req.body.fullName, 150);
    const phone = normalizePhone(req.body.phone);
    const age = Number(req.body.age);
    const email = clean(req.body.email, 200);
    const currentJob = clean(req.body.currentJob, 150);
    const location = clean(req.body.location, 150);

    if (
      !fullName ||
      !phone ||
      !Number.isInteger(age) ||
      age < 18 ||
      age > 120 ||
      !currentJob ||
      !location ||
      (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    ) {
      return res.status(400).json({
        ok: false,
        message: "Check your details. Applicants must be at least 18 and phone must be valid."
      });
    }

    await pool.query(
      `UPDATE gdf_applications
       SET full_name = $1,
           phone = $2,
           age = $3,
           email = $4,
           current_job = $5,
           current_location = $6,
           details_review_status = 'submitted'
       WHERE id = $7`,
      [fullName, phone, age, email || null, currentJob, location, application.id]
    );

    setGateDecision(application.id, "details", "pending");

    const bot = await getApplicationBot(application);

    await sendWithBot(
      bot,
      `<b>GATE 2 — APPLICANT DETAILS REVIEW</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Name:</b> ${escapeHtml(fullName)}\n` +
      `<b>Phone:</b> ${escapeHtml(phone)}\n` +
      `<b>Age:</b> ${age}\n` +
      `<b>Email:</b> ${escapeHtml(email || "Not provided")}\n` +
      `<b>Occupation:</b> ${escapeHtml(currentJob)}\n` +
      `<b>Location:</b> ${escapeHtml(location)}\n\n` +
      `Approve to continue to Purpose selection:`,
      {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "ACCEPT",
              callback_data: `gate:details:accept:${application.id}`
            },
            {
              text: "REJECT",
              callback_data: `gate:details:reject:${application.id}`
            }
          ]]
        }
      }
    );

    res.json({
      ok: true,
      gate: "details",
      decision: "pending",
      reference: application.reference,
      conversationToken: token
    });
  } catch (error) {
    console.error("Details gate error:", error.message);
    res.status(500).json({
      ok: false,
      message: "Unable to send details for Telegram review."
    });
  }
});

/* GATE 3: PURPOSE -> TELEGRAM ACCEPT / REJECT -> AMOUNT */

app.post("/api/gate/purpose", applicationLimiter, async (req, res) => {
  try {
    const token = clean(req.body.token, 128);
    const purpose = clean(req.body.purpose, 100);

    if (!token) {
      return res.status(400).json({
        ok: false,
        message: "Missing application session token."
      });
    }

    if (!purpose) {
      return res.status(400).json({
        ok: false,
        message: "Please choose a purpose before proceeding."
      });
    }

    const found = await pool.query(
      `SELECT id, reference, full_name, phone, language, promoter_id
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(token)]
    );

    if (!found.rowCount) {
      return res.status(404).json({
        ok: false,
        message: "Application session not found."
      });
    }

    const application = found.rows[0];

    await pool.query(
      `UPDATE gdf_applications
       SET purpose = $1,
           purpose_review_status = 'submitted'
       WHERE id = $2`,
      [purpose, application.id]
    );

    setGateDecision(application.id, "purpose", "pending");

    const bot = await getApplicationBot(application);

    await sendWithBot(
      bot,
      `<b>GATE 3 — PURPOSE OF FUNDS REVIEW</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Name:</b> ${escapeHtml(application.full_name || "Not provided")}\n` +
      `<b>Phone:</b> ${escapeHtml(application.phone || "Not provided")}\n` +
      `<b>Purpose:</b> ${escapeHtml(purpose)}\n\n` +
      `Approve to continue to Award Category selection:`,
      {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "ACCEPT",
              callback_data: `gate:purpose:accept:${application.id}`
            },
            {
              text: "REJECT",
              callback_data: `gate:purpose:reject:${application.id}`
            }
          ]]
        }
      }
    );

    res.json({
      ok: true,
      gate: "purpose",
      decision: "pending",
      reference: application.reference,
      conversationToken: token
    });
  } catch (error) {
    console.error("Purpose gate error:", error.message);
    res.status(500).json({
      ok: false,
      message: "Unable to send purpose for review."
    });
  }
});

/* GATE 4: AMOUNT -> TELEGRAM ACCEPT / REJECT -> CONFIRM DETAILS */

app.post("/api/gate/amount", applicationLimiter, async (req, res) => {
  try {
    const token = clean(req.body.token, 128);
    if (!token) {
      return res.status(400).json({
        ok: false,
        message: "Missing application session token."
      });
    }

    const requestedAmount = Number(req.body.requestedAmount);
    if (
      !Number.isFinite(requestedAmount) ||
      requestedAmount < 1 ||
      requestedAmount > 100000000
    ) {
      return res.status(400).json({
        ok: false,
        message: "Enter a valid requested amount in UGX."
      });
    }

    const found = await pool.query(
      `SELECT id, reference, full_name, phone, age, current_job,
              current_location, purpose, language, promoter_id
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(token)]
    );

    if (!found.rowCount) {
      return res.status(404).json({
        ok: false,
        message: "Application session not found."
      });
    }

    const application = found.rows[0];
    const purpose = clean(req.body.purpose, 100) || application.purpose || null;

    await pool.query(
      `UPDATE gdf_applications
       SET requested_amount = $1,
           purpose = COALESCE($2, purpose),
           second_stage_status = 'submitted'
       WHERE id = $3`,
      [requestedAmount, purpose, application.id]
    );

    setGateDecision(application.id, "amount", "pending");

    const bot = await getApplicationBot(application);

    await sendWithBot(
      bot,
      `<b>GATE 4 — AWARD CATEGORY REVIEW</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Name:</b> ${escapeHtml(application.full_name || "Not provided")}\n` +
      `<b>Phone:</b> ${escapeHtml(application.phone || "Not provided")}\n` +
      `<b>Purpose:</b> ${escapeHtml(purpose || "Not selected")}\n` +
      `<b>Amount:</b> UGX ${requestedAmount.toLocaleString("en-UG")}\n\n` +
      `Approve to show Application Received details confirmation:`,
      {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "ACCEPT",
              callback_data: `gate:amount:accept:${application.id}`
            },
            {
              text: "REJECT",
              callback_data: `gate:amount:reject:${application.id}`
            }
          ]]
        }
      }
    );

    res.json({
      ok: true,
      gate: "amount",
      decision: "pending",
      reference: application.reference,
      conversationToken: token
    });
  } catch (error) {
    console.error("Amount gate error:", error.message);
    res.status(500).json({
      ok: false,
      message: "Unable to send amount for Telegram review."
    });
  }
});

/* GATE 5: APPLICATION RECEIVED CONTINUE -> TELEGRAM ACCEPT / REJECT -> CONVERSATION */

app.post("/api/gate/conversation", applicationLimiter, async (req, res) => {
  try {
    const token = clean(req.body.token, 128);
    if (!token) {
      return res.status(400).json({
        ok: false,
        message: "Missing application session token."
      });
    }

    const found = await pool.query(
      `SELECT id, reference, full_name, phone, purpose, requested_amount,
              language, promoter_id
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(token)]
    );

    if (!found.rowCount) {
      return res.status(404).json({
        ok: false,
        message: "Application session not found."
      });
    }

    const application = found.rows[0];
    setGateDecision(application.id, "conversation", "pending");

    const bot = await getApplicationBot(application);

    await sendWithBot(
      bot,
      `<b>GATE 5 — CONVERSATION ACCESS REVIEW</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Name:</b> ${escapeHtml(application.full_name || "Not provided")}\n` +
      `<b>Phone:</b> ${escapeHtml(application.phone || "Not provided")}\n` +
      `<b>Purpose:</b> ${escapeHtml(application.purpose || "Not selected")}\n` +
      `<b>Amount:</b> ${application.requested_amount ? "UGX " + Number(application.requested_amount).toLocaleString("en-UG") : "Not selected"}\n\n` +
      `ACCEPT to move to the Conversation step:`,
      {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "ACCEPT",
              callback_data: `gate:conversation:accept:${application.id}`
            },
            {
              text: "REJECT",
              callback_data: `gate:conversation:reject:${application.id}`
            }
          ]]
        }
      }
    );

    res.json({
      ok: true,
      gate: "conversation",
      decision: "pending",
      reference: application.reference,
      conversationToken: token
    });
  } catch (error) {
    console.error("Conversation gate error:", error.message);
    res.status(500).json({
      ok: false,
      message: "Unable to send conversation step for Telegram review."
    });
  }
});

/* GATE STATUS POLLING */

app.get("/api/gate-status", async (req, res) => {
  try {
    const token = clean(req.query.token, 128);
    const gate = clean(req.query.gate, 30);

    if (
      !token ||
      !["language", "details", "purpose", "amount", "conversation"].includes(gate)
    ) {
      return res.status(400).json({
        ok: false,
        message: "Invalid gate status request."
      });
    }

    const found = await pool.query(
      `SELECT id, reference, status, details_review_status,
              purpose_review_status, second_stage_status
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(token)]
    );

    if (!found.rowCount) {
      return res.status(404).json({
        ok: false,
        message: "Application not found."
      });
    }

    const application = found.rows[0];
    let decision = getGateDecision(application.id, gate);

    if (decision === "pending") {
      if (gate === "details") {
        if (application.details_review_status === "accepted") decision = "accepted";
        else if (application.details_review_status === "rejected") decision = "rejected";
      } else if (gate === "purpose") {
        if (application.purpose_review_status === "accepted") decision = "accepted";
        else if (application.purpose_review_status === "rejected") decision = "rejected";
      } else if (gate === "amount") {
        if (application.second_stage_status === "accepted") decision = "accepted";
        else if (application.second_stage_status === "rejected") decision = "rejected";
      } else if (gate === "conversation") {
        if (application.status === "accepted") decision = "accepted";
        else if (application.status === "rejected") decision = "rejected";
      }
    }

    res.json({
      ok: true,
      gate,
      decision,
      reference: application.reference,
      conversationToken: token,
      message:
        decision === "rejected"
          ? `Rejected on Telegram during ${gate} review.`
          : decision === "accepted"
            ? `Accepted on Telegram during ${gate} review.`
            : "Please wait..."
    });
  } catch (error) {
    console.error("Gate status error:", error.message);
    res.status(500).json({ ok: false });
  }
});

/* START CONVERSATION WITH AUTO-SENT PAYMENT METHOD SELECTION */

app.post("/api/chat/:token/start", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, status, second_stage_status
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) {
      return res.status(404).json({ ok: false });
    }

    const application = result.rows[0];
    const allowed =
      application.status === "accepted" ||
      application.second_stage_status === "accepted";

    if (!allowed) {
      return res.status(403).json({ ok: false });
    }

    await ensurePaymentMethodOpeningMessage(application.id);

    res.json({ ok: true });
  } catch (error) {
    console.error("Start conversation error:", error.message);
    res.status(500).json({ ok: false });
  }
});

/* HEALTH & CHAT ROUTES */

app.get("/api/second-stage/:token", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT reference, status, details_review_status,
              purpose_review_status, second_stage_status, language
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) {
      return res.status(404).json({ ok: false });
    }

    const application = result.rows[0];
    const accepted =
      application.status === "accepted" ||
      application.second_stage_status === "accepted";

    res.json({
      ok: true,
      reference: application.reference,
      status: accepted ? "accepted" : application.status,
      purposeReviewStatus: application.purpose_review_status,
      secondStageStatus: accepted ? "accepted" : application.second_stage_status,
      language: application.language || "en"
    });
  } catch (error) {
    console.error("Status error:", error.message);
    res.status(500).json({ ok: false });
  }
});

app.get("/chat/:token", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, status, second_stage_status
       FROM gdf_applications
       WHERE private_token_hash=$1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) return res.status(404).send("Invalid application link.");

    const record = result.rows[0];
    const allowed =
      record.status === "accepted" || record.second_stage_status === "accepted";

    if (!allowed) {
      return res.status(403).send("Please wait for acceptance to open the conversation.");
    }

    await ensurePaymentMethodOpeningMessage(record.id);

    res.sendFile(path.join(PUBLIC_DIR, "chat.html"));
  } catch (error) {
    console.error("Chat page error:", error.message);
    res.status(500).send("Unable to open conversation.");
  }
});

app.get("/api/chat/:token", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, reference, status, second_stage_status, language
       FROM gdf_applications
       WHERE private_token_hash=$1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) return res.status(404).json({ ok: false });

    const application = result.rows[0];
    const allowed =
      application.status === "accepted" ||
      application.second_stage_status === "accepted";

    if (!allowed) {
      return res.status(403).json({ ok: false });
    }

    await ensurePaymentMethodOpeningMessage(application.id);

    const messages = await pool.query(
      `SELECT id, sender, message, created_at,
              media_type, media_mime_type
       FROM gdf_conversations
       WHERE application_id=$1
       ORDER BY created_at ASC`,
      [application.id]
    );

    res.json({
      ok: true,
      reference: application.reference,
      language: application.language || "en",
      messages: messages.rows.map(item => ({
        ...item,
        mediaUrl: item.media_type === "photo"
          ? `/api/chat/${encodeURIComponent(req.params.token)}/media/${item.id}`
          : null
      }))
    });
  } catch (error) {
    console.error("Chat loading error:", error.message);
    res.status(500).json({ ok: false });
  }
});

app.get("/api/chat/:token/media/:messageId", async (req, res) => {
  try {
    const messageId = Number(req.params.messageId);

    if (!Number.isSafeInteger(messageId) || messageId < 1) {
      return res.sendStatus(404);
    }

    const result = await pool.query(
      `SELECT a.id, a.promoter_id, c.media_file_id, c.media_mime_type
       FROM gdf_applications a
       JOIN gdf_conversations c ON c.application_id=a.id
       WHERE a.private_token_hash=$1
         AND (a.status='accepted' OR a.second_stage_status='accepted')
         AND c.id=$2 AND c.media_type='photo'`,
      [hashToken(req.params.token), messageId]
    );

    if (!result.rowCount) return res.sendStatus(404);

    const record = result.rows[0];

    if (!ALLOWED_IMAGE_TYPES[record.media_mime_type]) {
      return res.sendStatus(404);
    }

    const bot = await getApplicationBot(record);

    const fileInfo = await botRequest(bot.token, "getFile", {
      file_id: record.media_file_id
    });

    if (!fileInfo.file_path) return res.sendStatus(404);

    const response = await fetch(
      `https://api.telegram.org/file/bot${bot.token}/${fileInfo.file_path}`
    );

    if (!response.ok) throw new Error("Unable to retrieve photo.");

    const buffer = Buffer.from(await response.arrayBuffer());

    if (!buffer.length || buffer.length > 20 * 1024 * 1024) {
      return res.sendStatus(404);
    }

    res.set({
      "Content-Type": record.media_mime_type,
      "Content-Length": String(buffer.length),
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Disposition": "inline"
    });

    res.status(200).end(buffer);
  } catch (error) {
    console.error("Photo retrieval error:", error.message);
    if (!res.headersSent) res.sendStatus(500);
  }
});

app.post("/api/chat/:token", messageLimiter, async (req, res) => {
  try {
    const message = cleanMessage(req.body.message, 10000);

    if (!message) {
      return res.status(400).json({
        ok: false,
        message: "Message cannot be empty."
      });
    }

    const result = await pool.query(
      `SELECT id, reference, full_name, phone, status, second_stage_status,
              promoter_id
       FROM gdf_applications
       WHERE private_token_hash=$1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) return res.status(404).json({ ok: false });

    const application = result.rows[0];
    const allowed =
      application.status === "accepted" ||
      application.second_stage_status === "accepted";

    if (!allowed) {
      return res.status(403).json({ ok: false });
    }

    await pool.query(
      `INSERT INTO gdf_conversations
       (application_id, sender, channel, message)
       VALUES ($1,'customer','website',$2)`,
      [application.id, message]
    );

    const chosenPaymentMethod = normalizePaymentChoice(message);
    if (chosenPaymentMethod) {
      await removePaymentMethodPrompt(application.id);
    }

    const bot = await getApplicationBot(application);

    const telegramText = chosenPaymentMethod
      ? `<b>PAYMENT METHOD CHOSEN: ${escapeHtml(chosenPaymentMethod.toUpperCase())}</b>\n\n` +
        `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
        `<b>Name:</b> ${escapeHtml(application.full_name || "Applicant")}\n` +
        `<b>Phone:</b> ${escapeHtml(application.phone || "Not provided")}\n` +
        `<b>Selected Network:</b> <b>${escapeHtml(chosenPaymentMethod)}</b>`
      : `<b>NEW CUSTOMER MESSAGE</b>\n\n` +
        `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
        `<b>Name:</b> ${escapeHtml(application.full_name || "Applicant")}\n\n` +
        `${escapeHtml(message)}`;

    await sendWithBot(
      bot,
      telegramText,
      {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "Reply to customer",
              callback_data: `reply:${application.id}`
            }
          ]]
        }
      }
    );

    res.json({ ok: true, message: "Message sent." });
  } catch (error) {
    console.error("Customer message error:", error.message);
    res.status(500).json({
      ok: false,
      message: "Unable to send your message."
    });
  }
});

app.post(
  "/api/chat/:token/image",
  messageLimiter,
  imageLimiter,
  express.raw({
    type: ["image/jpeg", "image/png", "image/webp"],
    limit: "5mb"
  }),
  async (req, res) => {
    try {
      const mimeType = String(req.headers["content-type"] || "")
        .split(";")[0].trim().toLowerCase();

      if (!ALLOWED_IMAGE_TYPES[mimeType]) {
        return res.status(415).json({ ok: false });
      }

      if (!Buffer.isBuffer(req.body) || !req.body.length) {
        return res.status(400).json({ ok: false });
      }

      if (req.body.length > 5 * 1024 * 1024) {
        return res.status(413).json({ ok: false });
      }

      const caption = cleanMessage(req.get("X-Image-Caption") || "", 1000);

      const result = await pool.query(
        `SELECT id, reference, full_name, status, second_stage_status,
                promoter_id
         FROM gdf_applications
         WHERE private_token_hash=$1`,
        [hashToken(req.params.token)]
      );

      if (!result.rowCount) return res.status(404).json({ ok: false });

      const application = result.rows[0];
      const allowed =
        application.status === "accepted" ||
        application.second_stage_status === "accepted";

      if (!allowed) {
        return res.status(403).json({ ok: false });
      }

      const bot = await getApplicationBot(application);

      const sentPhoto = await sendPhotoWithBot(
        bot,
        req.body,
        mimeType,
        caption,
        {
          reply_markup: {
            inline_keyboard: [[
              {
                text: "Reply to customer",
                callback_data: `reply:${application.id}`
              }
            ]]
          }
        }
      );

      const photos = Array.isArray(sentPhoto.photo) ? sentPhoto.photo : [];
      const largest = photos[photos.length - 1];

      if (!largest || !largest.file_id) {
        throw new Error("Telegram did not return a photo reference.");
      }

      await pool.query(
        `INSERT INTO gdf_conversations
         (application_id, sender, channel, message,
          media_type, media_file_id, media_mime_type, media_file_name)
         VALUES ($1,'customer','website',$2,'photo',$3,$4,$5)`,
        [
          application.id,
          caption,
          largest.file_id,
          mimeType,
          `applicant-photo.${ALLOWED_IMAGE_TYPES[mimeType]}`
        ]
      );

      res.json({ ok: true, message: "Photo sent." });
    } catch (error) {
      console.error("Applicant photo error:", error.message);
      res.status(500).json({
        ok: false,
        message: "Unable to send the photo."
      });
    }
  }
);

/* TELEGRAM UPDATE HANDLER — MAIN BOT AND PROMOTER BOTS */

async function processTelegramUpdate(update, bot) {
  if (update.callback_query) {
    const query = update.callback_query;
    const chatId = String(query.message?.chat?.id || "");

    if (chatId !== String(bot.chatId)) {
      await botRequest(bot.token, "answerCallbackQuery", {
        callback_query_id: query.id,
        text: "Not authorized."
      });
      return;
    }

    const data = String(query.data || "");

    /* HANDLE GATE ACCEPT / REJECT CALLBACKS */
    const gateMatch = data.match(
      /^gate:(language|details|purpose|amount|conversation):(accept|reject):([0-9a-f-]{36})$/i
    );

    if (gateMatch) {
      const gate = gateMatch[1].toLowerCase();
      const accepted = gateMatch[2].toLowerCase() === "accept";
      const applicationId = gateMatch[3];
      const decision = accepted ? "accepted" : "rejected";

      const found = await pool.query(
        `SELECT * FROM gdf_applications WHERE id=$1`,
        [applicationId]
      );

      if (!found.rowCount) {
        await botRequest(bot.token, "answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Application not found."
        });
        return;
      }

      const application = found.rows[0];

      if (
        String(application.promoter_id || "") !==
        String(bot.promoterId || "")
      ) {
        await botRequest(bot.token, "answerCallbackQuery", {
          callback_query_id: query.id,
          text: "This application belongs to another account."
        });
        return;
      }

      setGateDecision(applicationId, gate, decision);

      if (gate === "details") {
        await pool.query(
          `UPDATE gdf_applications SET details_review_status=$1 WHERE id=$2`,
          [decision, applicationId]
        );
      } else if (gate === "purpose") {
        await pool.query(
          `UPDATE gdf_applications SET purpose_review_status=$1 WHERE id=$2`,
          [decision, applicationId]
        );
      } else if (gate === "amount") {
        await pool.query(
          `UPDATE gdf_applications SET second_stage_status=$1 WHERE id=$2`,
          [decision, applicationId]
        );
      } else if (gate === "conversation") {
        await pool.query(
          `UPDATE gdf_applications
           SET status=$1,
               second_stage_status=CASE WHEN $1='accepted' THEN 'accepted' ELSE second_stage_status END
           WHERE id=$2`,
          [decision, applicationId]
        );

        if (accepted) {
          await ensurePaymentMethodOpeningMessage(applicationId);
        }
      }

      await botRequest(bot.token, "answerCallbackQuery", {
        callback_query_id: query.id,
        text: accepted ? "Accepted." : "Rejected."
      });

      try {
        await botRequest(bot.token, "editMessageReplyMarkup", {
          chat_id: chatId,
          message_id: query.message.message_id,
          reply_markup: { inline_keyboard: [] }
        });
      } catch (_) {}

      await botRequest(bot.token, "sendMessage", {
        chat_id: chatId,
        text: `${application.reference} [${gate.toUpperCase()}]: ${decision.toUpperCase()}.`
      });

      return;
    }

    /* SELECT CUSTOMER CONVERSATION */

    if (data.startsWith("reply:")) {
      const applicationId = data.slice(6);

      const found = await pool.query(
        `SELECT id, reference, full_name, status, second_stage_status,
                promoter_id
         FROM gdf_applications WHERE id=$1`,
        [applicationId]
      );

      const allowed =
        found.rowCount &&
        (found.rows[0].status === "accepted" ||
          found.rows[0].second_stage_status === "accepted") &&
        String(found.rows[0].promoter_id || "") === String(bot.promoterId || "");

      if (!allowed) {
        await botRequest(bot.token, "answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Conversation unavailable."
        });
        return;
      }

      const application = found.rows[0];
      activeApplications.set(chatId, String(application.id));

      await botRequest(bot.token, "answerCallbackQuery", {
        callback_query_id: query.id,
        text: "Application selected."
      });

      await botRequest(bot.token, "sendMessage", {
        chat_id: chatId,
        text:
          `Selected ${application.reference}.\n` +
          `Customer: ${application.full_name || "Applicant"}\n\n` +
          `Send a text message or photo. Text replies require confirmation.`
      });

      return;
    }

    /* CONFIRM WEBSITE TEXT REPLY */

    if (data.startsWith("deliver:")) {
      const parts = data.split(":");
      const applicationId = parts[2];
      const draftKey = `${chatId}:${query.message.message_id}`;
      const draft = replyDrafts.get(draftKey);

      if (!draft || draft.applicationId !== applicationId || parts[1] !== "web") {
        await botRequest(bot.token, "answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Reply has expired."
        });
        return;
      }

      const found = await pool.query(
        `SELECT id, reference, status, second_stage_status, promoter_id
         FROM gdf_applications WHERE id=$1`,
        [applicationId]
      );

      const allowed =
        found.rowCount &&
        (found.rows[0].status === "accepted" ||
          found.rows[0].second_stage_status === "accepted") &&
        String(found.rows[0].promoter_id || "") === String(bot.promoterId || "");

      if (!allowed) {
        replyDrafts.delete(draftKey);

        await botRequest(bot.token, "answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Conversation unavailable."
        });
        return;
      }

      await pool.query(
        `INSERT INTO gdf_conversations
         (application_id, sender, channel, message)
         VALUES ($1,'admin','website',$2)`,
        [applicationId, draft.message]
      );

      replyDrafts.delete(draftKey);

      await botRequest(bot.token, "answerCallbackQuery", {
        callback_query_id: query.id,
        text: "Reply saved."
      });

      await botRequest(bot.token, "sendMessage", {
        chat_id: chatId,
        text: `Reply saved to ${found.rows[0].reference}.`
      });

      return;
    }

    await botRequest(bot.token, "answerCallbackQuery", {
      callback_query_id: query.id
    });

    return;
  }

  /* PROMOTER OR MAIN BOT SENDS MESSAGE OR PHOTO */

  if (update.message) {
    const message = update.message;
    const chatId = String(message.chat?.id || "");

    if (chatId !== String(bot.chatId) || message.from?.is_bot) return;

    const applicationId = activeApplications.get(chatId);

    if (!applicationId) {
      if (message.photo || message.text) {
        await botRequest(bot.token, "sendMessage", {
          chat_id: chatId,
          text: "First select an application using its Reply button."
        });
      }
      return;
    }

    const found = await pool.query(
      `SELECT id, reference, status, second_stage_status, promoter_id
       FROM gdf_applications WHERE id=$1`,
      [applicationId]
    );

    const allowed =
      found.rowCount &&
      (found.rows[0].status === "accepted" ||
        found.rows[0].second_stage_status === "accepted") &&
      String(found.rows[0].promoter_id || "") === String(bot.promoterId || "");

    if (!allowed) {
      activeApplications.delete(chatId);

      await botRequest(bot.token, "sendMessage", {
        chat_id: chatId,
        text: "This conversation is unavailable. Select another application."
      });
      return;
    }

    const application = found.rows[0];

    /* BOT PHOTO TO WEBSITE */

    if (Array.isArray(message.photo) && message.photo.length) {
      const photo = message.photo[message.photo.length - 1];
      const caption = cleanMessage(message.caption || "", 1000);

      await pool.query(
        `INSERT INTO gdf_conversations
         (application_id, sender, channel, message,
          media_type, media_file_id, media_mime_type, media_file_name)
         VALUES ($1,'admin','telegram',$2,'photo',$3,$4,$5)`,
        [
          applicationId,
          caption,
          photo.file_id,
          "image/jpeg",
          "telegram-photo.jpg"
        ]
      );

      await botRequest(bot.token, "sendMessage", {
        chat_id: chatId,
        text: `Photo saved to the website conversation for ${application.reference}.`
      });

      return;
    }

    /* BOT TEXT TO WEBSITE — CONFIRMATION */

    const text = cleanMessage(message.text, 10000);

    if (!text || text.startsWith("/")) return;

    const preview = await botRequest(bot.token, "sendMessage", {
      chat_id: chatId,
      text:
        `YOUR REPLY FOR ${application.reference}\n\n` +
        `${text}\n\nSave this reply to the website conversation?`,
      reply_markup: {
        inline_keyboard: [[
          {
            text: "SEND TO WEBSITE",
            callback_data: `deliver:web:${applicationId}`
          }
        ]]
      }
    });

    replyDrafts.set(
      `${chatId}:${preview.message_id}`,
      {
        applicationId: String(applicationId),
        message: text
      }
    );
  }
}

/* MAIN TELEGRAM WEBHOOK */

app.post("/telegram/webhook", async (req, res) => {
  if (TELEGRAM_WEBHOOK_SECRET) {
    const supplied = req.get("X-Telegram-Bot-Api-Secret-Token") || "";

    if (!safeEqual(supplied, TELEGRAM_WEBHOOK_SECRET)) {
      return res.sendStatus(401);
    }
  }

  res.sendStatus(200);

  try {
    if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_ADMIN_CHAT_ID) return;

    await processTelegramUpdate(req.body, {
      token: TELEGRAM_BOT_TOKEN,
      chatId: TELEGRAM_ADMIN_CHAT_ID,
      promoterId: null
    });
  } catch (error) {
    console.error("Main Telegram webhook error:", error.message);
  }
});

/* EACH PROMOTER HAS A SEPARATE WEBHOOK */

app.post("/telegram/promoter/:webhookId", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, bot_token_encrypted, chat_id, webhook_id
       FROM gdf_promoters
       WHERE webhook_id=$1 AND active=TRUE`,
      [req.params.webhookId]
    );

    if (!result.rowCount) return res.sendStatus(404);

    const promoter = result.rows[0];
    const expected = promoterWebhookSecret(promoter.webhook_id);
    const supplied = req.get("X-Telegram-Bot-Api-Secret-Token") || "";

    if (!safeEqual(supplied, expected)) return res.sendStatus(401);

    res.sendStatus(200);

    const bot = {
      token: decryptBotToken(promoter.bot_token_encrypted),
      chatId: String(promoter.chat_id),
      promoterId: promoter.id
    };

    await processTelegramUpdate(req.body, bot);
  } catch (error) {
    console.error("Promoter webhook error:", error.message);

    if (!res.headersSent) res.sendStatus(500);
  }
});

/* PROMOTER REGISTRATION PAGE */

app.get("/promoter/register/:inviteToken", (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

/* WEBSITE FALLBACK */

app.get(/.*/, (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

/* START */

async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", async () => {
      console.log(`GIVE DIRECT SERVICE PROMOTION running on port ${PORT}`);

      await registerTelegramWebhook();
      await registerAllPromoterWebhooks();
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
