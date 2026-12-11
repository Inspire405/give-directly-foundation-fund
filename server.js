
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

const activeApplications = new Map();
const replyDrafts = new Map();

app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "50kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public")));

const applicationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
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

const PURPOSES = [
  "Start a new business",
  "Expand an existing business",
  "Pay school fees",
  "Pay outstanding bills",
  "Pay taxes"
];

const ALLOWED_IMAGE_TYPES = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/webp": "webp"
};

function clean(value, max = 200) {
  return typeof value === "string"
    ? value.trim().replace(/\s+/g, " ").slice(0, max)
    : "";
}

function cleanMessage(value, max = 10000) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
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

function localized(language, english, luganda) {
  return language === "lg" ? luganda : english;
}

async function telegram(method, payload = {}) {
  if (!TELEGRAM_BOT_TOKEN) {
    throw new Error("Telegram bot token is not configured.");
  }

  const response = await fetch(
    `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/${method}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }
  );

  const result = await response.json();

  if (!response.ok || !result.ok) {
    throw new Error(result.description || "Telegram API request failed.");
  }

  return result.result;
}

async function sendTelegram(message, extra = {}) {
  if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_ADMIN_CHAT_ID) {
    throw new Error("Telegram bot or admin chat is not configured.");
  }

  await telegram("sendMessage", {
    chat_id: TELEGRAM_ADMIN_CHAT_ID,
    text: message,
    parse_mode: "HTML",
    ...extra
  });

  return true;
}

async function sendTelegramPhoto(buffer, mimeType, caption, extra = {}) {
  if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_ADMIN_CHAT_ID) {
    throw new Error("Telegram bot or admin chat is not configured.");
  }

  const extension = ALLOWED_IMAGE_TYPES[mimeType];

  if (!extension) {
    throw new Error("Unsupported image type.");
  }

  const form = new FormData();

  form.append("chat_id", TELEGRAM_ADMIN_CHAT_ID);
  form.append(
    "photo",
    new Blob([buffer], { type: mimeType }),
    `applicant-photo.${extension}`
  );

  if (caption) {
    form.append("caption", caption.slice(0, 1024));
  }

  if (extra.reply_markup) {
    form.append("reply_markup", JSON.stringify(extra.reply_markup));
  }

  const response = await fetch(
    `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendPhoto`,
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

async function addConversationMessage(applicationId, sender, message) {
  await pool.query(
    `INSERT INTO gdf_conversations
     (application_id, sender, channel, message)
     VALUES ($1,$2,'website',$3)`,
    [applicationId, sender, message]
  );
}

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
        REFERENCES gdf_applications(id)
        ON DELETE CASCADE,
      sender VARCHAR(20) NOT NULL,
      channel VARCHAR(20) NOT NULL DEFAULT 'website',
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    ALTER TABLE gdf_applications
    ALTER COLUMN full_name DROP NOT NULL,
    ALTER COLUMN phone DROP NOT NULL,
    ALTER COLUMN district DROP NOT NULL,
    ALTER COLUMN requested_amount DROP NOT NULL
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
    ["purpose", "VARCHAR(100)"]
  ];

  for (const [name, type] of columns) {
    await pool.query(
      `ALTER TABLE gdf_applications ADD COLUMN IF NOT EXISTS ${name} ${type}`
    );
  }

  // Additive photo columns; existing conversation records are preserved.
  await pool.query(`
    ALTER TABLE gdf_conversations
    ADD COLUMN IF NOT EXISTS media_type VARCHAR(30),
    ADD COLUMN IF NOT EXISTS media_file_id TEXT,
    ADD COLUMN IF NOT EXISTS media_mime_type VARCHAR(100),
    ADD COLUMN IF NOT EXISTS media_file_name VARCHAR(255)
  `);

  await pool.query(`
    UPDATE gdf_applications
    SET details_review_status = 'accepted'
    WHERE second_stage_status = 'accepted'
      AND details_review_status IS NULL
  `);

  await pool.query(`
    UPDATE gdf_applications
    SET purpose_review_status = second_stage_status
    WHERE second_stage_status IN ('submitted','rejected')
      AND details_review_status = 'accepted'
      AND purpose_review_status IS NULL
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS gdf_conversations_application_idx
    ON gdf_conversations(application_id, created_at)
  `);

  console.log("GDF PostgreSQL tables are ready.");
}

async function registerTelegramWebhook() {
  if (!TELEGRAM_BOT_TOKEN || !PUBLIC_BASE_URL) {
    console.log("Telegram webhook not registered: check bot token and PUBLIC_BASE_URL.");
    return;
  }

  const payload = {
    url: PUBLIC_BASE_URL + "/telegram/webhook",
    allowed_updates: ["message", "callback_query"]
  };

  if (TELEGRAM_WEBHOOK_SECRET) {
    payload.secret_token = TELEGRAM_WEBHOOK_SECRET;
  }

  try {
    await telegram("setWebhook", payload);
    console.log("Telegram webhook registered.");
  } catch (error) {
    console.error("Telegram webhook registration failed:", error.message);
  }
}

function statusForWebsite(application) {
  if (application.status !== "accepted") {
    return {
      detailsReviewStatus: "not_started",
      purposeReviewStatus: "not_started",
      secondStageStatus: "not_started"
    };
  }

  const details = application.details_review_status || "not_submitted";
  const purpose = application.purpose_review_status || "not_submitted";

  let secondStageStatus;

  if (details === "rejected") {
    secondStageStatus = "details_rejected";
  } else if (details === "submitted") {
    secondStageStatus = "details_submitted";
  } else if (details !== "accepted") {
    secondStageStatus = "not_submitted";
  } else if (purpose === "rejected") {
    secondStageStatus = "rejected";
  } else if (purpose === "accepted") {
    secondStageStatus = "accepted";
  } else if (purpose === "submitted") {
    secondStageStatus = "submitted";
  } else {
    secondStageStatus = "details_approved";
  }

  return {
    detailsReviewStatus: details,
    purposeReviewStatus: purpose,
    secondStageStatus
  };
}

/* HEALTH CHECK */

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      ok: true,
      database: "connected",
      projectTables: "gdf_applications and gdf_conversations",
      approvalStages: 3,
      detailsReview: true,
      purposeReview: true,
      purposeSelection: true,
      photoMessaging: true,
      telegramConfigured: Boolean(
        TELEGRAM_BOT_TOKEN && TELEGRAM_ADMIN_CHAT_ID
      ),
      telegramWebhookConfigured: Boolean(
        TELEGRAM_BOT_TOKEN && PUBLIC_BASE_URL
      )
    });
  } catch (error) {
    console.error("Health check error:", error.message);
    res.status(500).json({
      ok: false,
      database: "disconnected"
    });
  }
});

/* STAGE 1: INITIAL REQUEST */

app.post("/api/applications", applicationLimiter, async (req, res) => {
  let applicationId;

  try {
    const language = req.body.language === "lg" ? "lg" : "en";
    applicationId = crypto.randomUUID();

    const reference = generateReference();
    const privateToken = generateToken();

    await pool.query(
      `INSERT INTO gdf_applications
       (id, reference, private_token_hash, status, language)
       VALUES ($1,$2,$3,'received',$4)`,
      [
        applicationId,
        reference,
        hashToken(privateToken),
        language
      ]
    );

    await addConversationMessage(
      applicationId,
      "system",
      localized(
        language,
        "Your request has been received and is awaiting the first review.",
        "Okusaba kwo kufuniddwa era kulindiridde okwekebejjebwa okusooka."
      )
    );

    await sendTelegram(
      `<b>NEW REQUEST — STAGE 1 REVIEW</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(reference)}\n` +
      `<b>Website language:</b> ${language === "lg" ? "Luganda" : "English"}\n\n` +
      `The applicant has selected CONTINUE. Review the request:`,
      {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "ACCEPT",
              callback_data: `stage1:accept:${applicationId}`
            },
            {
              text: "REJECT",
              callback_data: `stage1:reject:${applicationId}`
            }
          ]]
        }
      }
    );

    res.status(201).json({
      ok: true,
      reference,
      conversationToken: privateToken,
      language,
      status: "received"
    });
  } catch (error) {
    console.error("First-stage request error:", error);

    if (applicationId) {
      try {
        await pool.query(
          "DELETE FROM gdf_applications WHERE id = $1",
          [applicationId]
        );
      } catch (deleteError) {
        console.error("Cleanup error:", deleteError.message);
      }
    }

    res.status(500).json({
      ok: false,
      message: "Unable to send your request for review. Please try again."
    });
  }
});

/* APPLICATION STATUS */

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
      return res.status(404).json({
        ok: false,
        message: "Application not found."
      });
    }

    const application = result.rows[0];

    res.json({
      ok: true,
      reference: application.reference,
      status: application.status,
      ...statusForWebsite(application),
      language: application.language || "en"
    });
  } catch (error) {
    console.error("Status check error:", error);
    res.status(500).json({ ok: false });
  }
});

/* STAGE 2: PERSONAL DETAILS REVIEW */

app.post("/api/second-stage/:token", applicationLimiter, async (req, res) => {
  try {
    const tokenHash = hashToken(req.params.token);

    const found = await pool.query(
      `SELECT id, reference, status, details_review_status, language
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [tokenHash]
    );

    if (!found.rowCount) {
      return res.status(404).json({
        ok: false,
        message: "Application not found."
      });
    }

    const application = found.rows[0];
    const language = application.language || "en";

    if (application.status !== "accepted") {
      return res.status(403).json({
        ok: false,
        message: "The first review must be accepted before continuing."
      });
    }

    if (application.details_review_status) {
      return res.status(409).json({
        ok: false,
        message: "Your details have already been submitted for review."
      });
    }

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
        message: "Please check all required details. Applicants must be at least 18."
      });
    }

    const update = await pool.query(
      `UPDATE gdf_applications
       SET full_name = $1,
           phone = $2,
           age = $3,
           email = $4,
           current_job = $5,
           current_location = $6,
           details_review_status = 'submitted'
       WHERE id = $7
         AND status = 'accepted'
         AND details_review_status IS NULL
       RETURNING id`,
      [
        fullName,
        phone,
        age,
        email || null,
        currentJob,
        location,
        application.id
      ]
    );

    if (!update.rowCount) {
      return res.status(409).json({
        ok: false,
        message: "Your details have already been submitted or cannot be updated."
      });
    }

    await addConversationMessage(
      application.id,
      "system",
      localized(
        language,
        "Your personal details have been submitted and are awaiting the second review.",
        "Ebikwata ku ggwe biweereddwayo era birindiridde okwekebejjebwa okwokubiri."
      )
    );

    const notification =
      `<b>STAGE 2 REVIEW — PERSONAL DETAILS</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Website language:</b> ${language === "lg" ? "Luganda" : "English"}\n` +
      `<b>Full names:</b> ${escapeHtml(fullName)}\n` +
      `<b>Phone:</b> ${escapeHtml(phone)}\n` +
      `<b>Age:</b> ${age}\n` +
      `<b>Email:</b> ${escapeHtml(email || "Not provided")}\n` +
      `<b>Current job:</b> ${escapeHtml(currentJob)}\n` +
      `<b>Current location:</b> ${escapeHtml(location)}\n\n` +
      `Review the personal details. ACCEPT will unlock the purpose-selection page.`;

    try {
      await sendTelegram(notification, {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "ACCEPT",
              callback_data: `stage2:accept:${application.id}`
            },
            {
              text: "REJECT",
              callback_data: `stage2:reject:${application.id}`
            }
          ]]
        }
      });
    } catch (telegramError) {
      await pool.query(
        `UPDATE gdf_applications
         SET details_review_status = NULL
         WHERE id = $1 AND details_review_status = 'submitted'`,
        [application.id]
      );

      throw telegramError;
    }

    res.json({
      ok: true,
      nextStep: "details_review",
      message: "Your details have been submitted for review."
    });
  } catch (error) {
    console.error("Personal details review error:", error);

    res.status(500).json({
      ok: false,
      message: "Unable to submit your details for review. Please try again."
    });
  }
});

/* STAGE 3: PURPOSE REVIEW */

app.post("/api/purpose/:token", applicationLimiter, async (req, res) => {
  try {
    const tokenHash = hashToken(req.params.token);
    const purpose = clean(req.body.purpose, 100);

    if (!PURPOSES.includes(purpose)) {
      return res.status(400).json({
        ok: false,
        message: "Please select one of the listed purposes."
      });
    }

    const found = await pool.query(
      `SELECT id, reference, full_name, phone, age, email,
              current_job, current_location, status,
              details_review_status, purpose_review_status, language
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [tokenHash]
    );

    if (!found.rowCount) {
      return res.status(404).json({
        ok: false,
        message: "Application not found."
      });
    }

    const application = found.rows[0];
    const language = application.language || "en";

    if (
      application.status !== "accepted" ||
      application.details_review_status !== "accepted"
    ) {
      return res.status(403).json({
        ok: false,
        message: "Your personal details must be accepted before selecting a purpose."
      });
    }

    if (application.purpose_review_status) {
      return res.status(409).json({
        ok: false,
        message: "Your purpose has already been submitted for review."
      });
    }

    const update = await pool.query(
      `UPDATE gdf_applications
       SET purpose = $1,
           purpose_review_status = 'submitted',
           second_stage_status = 'submitted'
       WHERE id = $2
         AND status = 'accepted'
         AND details_review_status = 'accepted'
         AND purpose_review_status IS NULL
       RETURNING id`,
      [purpose, application.id]
    );

    if (!update.rowCount) {
      return res.status(409).json({
        ok: false,
        message: "Your purpose has already been submitted or cannot be updated."
      });
    }

    await addConversationMessage(
      application.id,
      "system",
      localized(
        language,
        "Your selected purpose has been submitted for the final review.",
        "Ekigendererwa ky'olonze kisindikiddwa okwekebejjebwa okusembayo."
      )
    );

    const notification =
      `<b>STAGE 3 REVIEW — PURPOSE OF SUPPORT</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Website language:</b> ${language === "lg" ? "Luganda" : "English"}\n` +
      `<b>Full names:</b> ${escapeHtml(application.full_name)}\n` +
      `<b>Phone:</b> ${escapeHtml(application.phone)}\n` +
      `<b>Age:</b> ${application.age}\n` +
      `<b>Email:</b> ${escapeHtml(application.email || "Not provided")}\n` +
      `<b>Current job:</b> ${escapeHtml(application.current_job)}\n` +
      `<b>Current location:</b> ${escapeHtml(application.current_location)}\n` +
      `<b>Purpose:</b> ${escapeHtml(purpose)}\n\n` +
      `Review the purpose and make the final decision:`;

    try {
      await sendTelegram(notification, {
        reply_markup: {
          inline_keyboard: [[
            {
              text: "ACCEPT",
              callback_data: `stage3:accept:${application.id}`
            },
            {
              text: "REJECT",
              callback_data: `stage3:reject:${application.id}`
            }
          ]]
        }
      });
    } catch (telegramError) {
      await pool.query(
        `UPDATE gdf_applications
         SET purpose_review_status = NULL,
             second_stage_status = NULL
         WHERE id = $1 AND purpose_review_status = 'submitted'`,
        [application.id]
      );

      throw telegramError;
    }

    res.json({
      ok: true,
      message: "Your purpose has been submitted for final review."
    });
  } catch (error) {
    console.error("Purpose submission error:", error);

    res.status(500).json({
      ok: false,
      message: "Unable to submit your purpose. Please try again."
    });
  }
});

/* CONVERSATION PAGE — ONLY AFTER FINAL ACCEPT */

app.get("/chat/:token", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT purpose_review_status
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) {
      return res.status(404).send("Invalid application link.");
    }

    if (result.rows[0].purpose_review_status !== "accepted") {
      return res.status(403).send("The conversation is not available yet.");
    }

    res.sendFile(path.join(__dirname, "public", "chat.html"));
  } catch (error) {
    console.error("Conversation page error:", error);
    res.status(500).send("Unable to open conversation.");
  }
});

/* LOAD CONVERSATION MESSAGES */

app.get("/api/chat/:token", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, reference, purpose_review_status, language
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) {
      return res.status(404).json({ ok: false });
    }

    const application = result.rows[0];

    if (application.purpose_review_status !== "accepted") {
      return res.status(403).json({
        ok: false,
        message: "The conversation is not available yet."
      });
    }

    const messages = await pool.query(
      `SELECT id, sender, message, created_at,
              media_type, media_mime_type
       FROM gdf_conversations
       WHERE application_id = $1
       ORDER BY created_at ASC`,
      [application.id]
    );

    res.json({
      ok: true,
      reference: application.reference,
      language: application.language || "en",
      messages: messages.rows.map((item) => ({
        ...item,
        mediaUrl: item.media_type === "photo"
          ? `/api/chat/${encodeURIComponent(req.params.token)}/media/${item.id}`
          : null
      }))
    });
  } catch (error) {
    console.error("Chat loading error:", error);
    res.status(500).json({ ok: false });
  }
});

/* SECURE PHOTO DISPLAY — TOKEN REQUIRED */

app.get("/api/chat/:token/media/:messageId", async (req, res) => {
  try {
    const messageId = Number(req.params.messageId);

    if (!Number.isSafeInteger(messageId) || messageId < 1) {
      return res.sendStatus(404);
    }

    const applicationResult = await pool.query(
      `SELECT id
       FROM gdf_applications
       WHERE private_token_hash = $1
         AND purpose_review_status = 'accepted'`,
      [hashToken(req.params.token)]
    );

    if (!applicationResult.rowCount) {
      return res.sendStatus(404);
    }

    const mediaResult = await pool.query(
      `SELECT media_file_id, media_mime_type
       FROM gdf_conversations
       WHERE id = $1
         AND application_id = $2
         AND media_type = 'photo'
       LIMIT 1`,
      [messageId, applicationResult.rows[0].id]
    );

    if (!mediaResult.rowCount) {
      return res.sendStatus(404);
    }

    const fileId = mediaResult.rows[0].media_file_id;
    const mimeType = mediaResult.rows[0].media_mime_type;

    if (
      !fileId ||
      !["image/jpeg", "image/png", "image/webp"].includes(mimeType)
    ) {
      return res.sendStatus(404);
    }

    const fileInfo = await telegram("getFile", {
      file_id: fileId
    });

    if (!fileInfo.file_path) {
      return res.sendStatus(404);
    }

    const fileResponse = await fetch(
      `https://api.telegram.org/file/bot${TELEGRAM_BOT_TOKEN}/${fileInfo.file_path}`
    );

    if (!fileResponse.ok) {
      throw new Error("Unable to retrieve photo from Telegram.");
    }

    const imageBuffer = Buffer.from(await fileResponse.arrayBuffer());

    if (!imageBuffer.length || imageBuffer.length > 20 * 1024 * 1024) {
      return res.sendStatus(404);
    }

    res.set({
      "Content-Type": mimeType,
      "Content-Length": String(imageBuffer.length),
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Disposition": "inline"
    });

    res.status(200).end(imageBuffer);
  } catch (error) {
    console.error("Photo retrieval error:", error.message);

    if (!res.headersSent) {
      res.sendStatus(500);
    }
  }
});

/* APPLICANT SENDS A TEXT MESSAGE */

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
      `SELECT id, reference, full_name, purpose_review_status
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) {
      return res.status(404).json({ ok: false });
    }

    const application = result.rows[0];

    if (application.purpose_review_status !== "accepted") {
      return res.status(403).json({
        ok: false,
        message: "The conversation is not available yet."
      });
    }

    await pool.query(
      `INSERT INTO gdf_conversations
       (application_id, sender, channel, message)
       VALUES ($1,'customer','website',$2)`,
      [application.id, message]
    );

    await sendTelegram(
      `<b>NEW CUSTOMER MESSAGE</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Name:</b> ${escapeHtml(application.full_name)}\n\n` +
      `${escapeHtml(message)}`,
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

    res.json({
      ok: true,
      message: "Message sent."
    });
  } catch (error) {
    console.error("Customer message error:", error);

    res.status(500).json({
      ok: false,
      message: "Unable to send your message."
    });
  }
});

/* APPLICANT SENDS A PHOTO FROM THE WEBSITE */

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
        .split(";")[0]
        .trim()
        .toLowerCase();

      if (!ALLOWED_IMAGE_TYPES[mimeType]) {
        return res.status(415).json({
          ok: false,
          message: "Please select a JPEG, PNG or WebP image."
        });
      }

      if (!Buffer.isBuffer(req.body) || !req.body.length) {
        return res.status(400).json({
          ok: false,
          message: "Please select an image first."
        });
      }

      if (req.body.length > 5 * 1024 * 1024) {
        return res.status(413).json({
          ok: false,
          message: "The image must be 5 MB or smaller."
        });
      }

      const caption = cleanMessage(req.get("X-Image-Caption") || "", 1000);

      const result = await pool.query(
        `SELECT id, reference, full_name, purpose_review_status
         FROM gdf_applications
         WHERE private_token_hash = $1`,
        [hashToken(req.params.token)]
      );

      if (!result.rowCount) {
        return res.status(404).json({ ok: false });
      }

      const application = result.rows[0];

      if (application.purpose_review_status !== "accepted") {
        return res.status(403).json({
          ok: false,
          message: "The conversation is not available yet."
        });
      }

      const sentPhoto = await sendTelegramPhoto(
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

      const photoSizes = Array.isArray(sentPhoto.photo)
        ? sentPhoto.photo
        : [];

      const largestPhoto = photoSizes[photoSizes.length - 1];

      if (!largestPhoto || !largestPhoto.file_id) {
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
          largestPhoto.file_id,
          mimeType,
          `applicant-photo.${ALLOWED_IMAGE_TYPES[mimeType]}`
        ]
      );

      res.json({
        ok: true,
        message: "Photo sent."
      });
    } catch (error) {
      console.error("Applicant photo upload error:", error.message);

      res.status(500).json({
        ok: false,
        message: "Unable to send the photo. Please try again."
      });
    }
  }
);

/* TELEGRAM WEBHOOK */

app.post("/telegram/webhook", async (req, res) => {
  if (TELEGRAM_WEBHOOK_SECRET) {
    const supplied = req.get("X-Telegram-Bot-Api-Secret-Token");

    if (supplied !== TELEGRAM_WEBHOOK_SECRET) {
      return res.sendStatus(401);
    }
  }

  res.sendStatus(200);

  try {
    const update = req.body;

    /* BUTTON CLICKS */

    if (update.callback_query) {
      const query = update.callback_query;
      const chatId = String(query.message?.chat?.id || "");

      if (chatId !== TELEGRAM_ADMIN_CHAT_ID) {
        await telegram("answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Not authorized."
        });
        return;
      }

      const data = String(query.data || "");

      const stageMatch = data.match(
        /^stage([123]):(accept|reject):([0-9a-f-]{36})$/i
      );

      if (stageMatch) {
        const stage = stageMatch[1];
        const accepted = stageMatch[2] === "accept";
        const applicationId = stageMatch[3];

        const result = await pool.query(
          `SELECT id, reference, status, details_review_status,
                  purpose_review_status, language
           FROM gdf_applications
           WHERE id = $1`,
          [applicationId]
        );

        if (!result.rowCount) {
          await telegram("answerCallbackQuery", {
            callback_query_id: query.id,
            text: "Application not found."
          });
          return;
        }

        const application = result.rows[0];
        const language = application.language || "en";
        let changed;

        if (stage === "1") {
          if (application.status !== "received") {
            await telegram("answerCallbackQuery", {
              callback_query_id: query.id,
              text: "This request has already been reviewed."
            });
            return;
          }

          changed = await pool.query(
            `UPDATE gdf_applications
             SET status = $1
             WHERE id = $2 AND status = 'received'
             RETURNING id`,
            [
              accepted ? "accepted" : "rejected",
              applicationId
            ]
          );

          if (!changed.rowCount) {
            await telegram("answerCallbackQuery", {
              callback_query_id: query.id,
              text: "This request has already been reviewed."
            });
            return;
          }

          const notice = accepted
            ? localized(
                language,
                "Your initial request has passed the first review. You may now complete the personal details form. This is not a guarantee of financial assistance.",
                "Okusaba kwo kuyise mu kwekebejjebwa okusooka. Kati osobola okujjuza foomu y'ebikwata ku ggwe. Kino tekikakasa kufuna buyambi bwa ssente."
              )
            : localized(
                language,
                "Your request was not accepted at the first review stage.",
                "Okusaba kwo tekukkiriziddwa mu kwekebejjebwa okusooka."
              );

          await addConversationMessage(applicationId, "system", notice);
        }

        else if (stage === "2") {
          if (
            application.status !== "accepted" ||
            application.details_review_status !== "submitted"
          ) {
            await telegram("answerCallbackQuery", {
              callback_query_id: query.id,
              text: "Personal details are not awaiting review."
            });
            return;
          }

          changed = await pool.query(
            `UPDATE gdf_applications
             SET details_review_status = $1
             WHERE id = $2
               AND status = 'accepted'
               AND details_review_status = 'submitted'
             RETURNING id`,
            [
              accepted ? "accepted" : "rejected",
              applicationId
            ]
          );

          if (!changed.rowCount) {
            await telegram("answerCallbackQuery", {
              callback_query_id: query.id,
              text: "Personal details have already been reviewed."
            });
            return;
          }

          const notice = accepted
            ? localized(
                language,
                "Your personal details have been accepted. You may now select your purpose of support. This is not a funding award.",
                "Ebikwata ku ggwe bikkiriziddwa. Kati osobola okulonda ekigendererwa ky'obuyambi. Kino si kirabo kya ssente."
              )
            : localized(
                language,
                "Your personal details were not accepted at the second review stage.",
                "Ebikwata ku ggwe tebyakkiriziddwa mu kwekebejjebwa okwokubiri."
              );

          await addConversationMessage(applicationId, "system", notice);
        }

        else if (stage === "3") {
          if (
            application.status !== "accepted" ||
            application.details_review_status !== "accepted" ||
            application.purpose_review_status !== "submitted"
          ) {
            await telegram("answerCallbackQuery", {
              callback_query_id: query.id,
              text: "The purpose is not awaiting final review."
            });
            return;
          }

          changed = await pool.query(
            `UPDATE gdf_applications
             SET purpose_review_status = $1,
                 second_stage_status = $1
             WHERE id = $2
               AND details_review_status = 'accepted'
               AND purpose_review_status = 'submitted'
             RETURNING id`,
            [
              accepted ? "accepted" : "rejected",
              applicationId
            ]
          );

          if (!changed.rowCount) {
            await telegram("answerCallbackQuery", {
              callback_query_id: query.id,
              text: "The final review has already been completed."
            });
            return;
          }

          const notice = accepted
            ? localized(
                language,
                "Your application has passed the final review stage. The website conversation is now available. This decision does not guarantee payment or financial assistance.",
                "Okusaba kwo kuyise mu kwekebejjebwa okusembayo. Kati osobola okukozesa ekifo eky'emboozi ku mukutu. Kino tekikakasa kusasulwa oba kufuna buyambi bwa ssente."
              )
            : localized(
                language,
                "Your application was not accepted at the final review stage.",
                "Okusaba kwo tekukkiriziddwa mu kwekebejjebwa okusembayo."
              );

          await addConversationMessage(applicationId, "system", notice);
        }

        await telegram("answerCallbackQuery", {
          callback_query_id: query.id,
          text: accepted ? "Accepted." : "Rejected."
        });

        try {
          await telegram("editMessageReplyMarkup", {
            chat_id: chatId,
            message_id: query.message.message_id,
            reply_markup: { inline_keyboard: [] }
          });
        } catch (_) {}

        await telegram("sendMessage", {
          chat_id: chatId,
          text:
            `${application.reference}: Stage ${stage} ` +
            `${accepted ? "ACCEPTED" : "REJECTED"}.`
        });

        return;
      }

      /* ADMIN SELECTS A CUSTOMER CONVERSATION */

      if (data.startsWith("reply:")) {
        const applicationId = data.slice(6);

        const result = await pool.query(
          `SELECT id, reference, full_name, purpose_review_status
           FROM gdf_applications
           WHERE id = $1`,
          [applicationId]
        );

        if (
          !result.rowCount ||
          result.rows[0].purpose_review_status !== "accepted"
        ) {
          await telegram("answerCallbackQuery", {
            callback_query_id: query.id,
            text: "Conversation is not available."
          });
          return;
        }

        const application = result.rows[0];

        activeApplications.set(chatId, String(application.id));

        await telegram("answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Application selected."
        });

        await telegram("sendMessage", {
          chat_id: chatId,
          text:
            `Selected ${application.reference}.\n` +
            `Customer: ${application.full_name}\n\n` +
            `You can now send a text message or photo. ` +
            `Text messages will show a confirmation button before delivery.`
        });

        return;
      }

      /* ADMIN CONFIRMS A TEXT REPLY TO THE WEBSITE */

      if (data.startsWith("deliver:")) {
        const parts = data.split(":");
        const choice = parts[1];
        const applicationId = parts[2];

        const draftKey = `${chatId}:${query.message.message_id}`;
        const draft = replyDrafts.get(draftKey);

        if (
          !draft ||
          draft.applicationId !== applicationId ||
          choice !== "web"
        ) {
          await telegram("answerCallbackQuery", {
            callback_query_id: query.id,
            text: "This reply has expired."
          });
          return;
        }

        const appResult = await pool.query(
          `SELECT id, reference, purpose_review_status
           FROM gdf_applications
           WHERE id = $1`,
          [applicationId]
        );

        if (
          !appResult.rowCount ||
          appResult.rows[0].purpose_review_status !== "accepted"
        ) {
          replyDrafts.delete(draftKey);

          await telegram("answerCallbackQuery", {
            callback_query_id: query.id,
            text: "Conversation is not available."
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

        await telegram("answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Reply saved to website."
        });

        await telegram("sendMessage", {
          chat_id: chatId,
          text:
            `Your reply has been saved to the website conversation for ` +
            `${appResult.rows[0].reference}.`
        });

        return;
      }

      await telegram("answerCallbackQuery", {
        callback_query_id: query.id
      });

      return;
    }

    /* ADMIN SENDS A TEXT MESSAGE OR PHOTO */

    if (update.message) {
      const message = update.message;
      const chatId = String(message.chat?.id || "");

      if (
        chatId !== TELEGRAM_ADMIN_CHAT_ID ||
        message.from?.is_bot
      ) {
        return;
      }

      const applicationId = activeApplications.get(chatId);

      if (!applicationId) {
        if (message.photo || message.text) {
          await telegram("sendMessage", {
            chat_id: chatId,
            text: "First select an application by tapping its Reply button."
          });
        }
        return;
      }

      const result = await pool.query(
        `SELECT id, reference, purpose_review_status
         FROM gdf_applications
         WHERE id = $1`,
        [applicationId]
      );

      if (
        !result.rowCount ||
        result.rows[0].purpose_review_status !== "accepted"
      ) {
        activeApplications.delete(chatId);

        await telegram("sendMessage", {
          chat_id: chatId,
          text: "This conversation is not available. Select an eligible application."
        });

        return;
      }

      const application = result.rows[0];

      /* ADMIN PHOTO -> WEBSITE */

      if (Array.isArray(message.photo) && message.photo.length > 0) {
        const largestPhoto = message.photo[message.photo.length - 1];
        const caption = cleanMessage(message.caption || "", 1000);

        if (!largestPhoto.file_id) {
          await telegram("sendMessage", {
            chat_id: chatId,
            text: "Telegram did not provide a valid photo reference."
          });
          return;
        }

        await pool.query(
          `INSERT INTO gdf_conversations
           (application_id, sender, channel, message,
            media_type, media_file_id, media_mime_type, media_file_name)
           VALUES ($1,'admin','telegram',$2,'photo',$3,'image/jpeg','telegram-photo.jpg')`,
          [
            applicationId,
            caption,
            largestPhoto.file_id
          ]
        );

        await telegram("sendMessage", {
          chat_id: chatId,
          text:
            `Photo saved to the website conversation for ` +
            `${application.reference}.`
        });

        return;
      }

      /* ADMIN TEXT -> WEBSITE: PREVIEW AND CONFIRM */

      const text = cleanMessage(message.text, 10000);

      if (!text || text.startsWith("/")) {
        return;
      }

      const preview = await telegram("sendMessage", {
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
  } catch (error) {
    console.error(
      "Telegram webhook processing error:",
      error.message
    );
  }
});

/* WEBSITE FALLBACK ROUTE */

app.get(/.*/, (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

/* START SERVER */

async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(
        `GIVE DIRECT SERVICE PROMOTION running on port ${PORT}`
      );

      registerTelegramWebhook();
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
