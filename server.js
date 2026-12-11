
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

  if (phone.startsWith("0")) phone = "+256" + phone.slice(1);
  else if (phone.startsWith("256")) phone = "+" + phone;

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

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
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
    console.log("Telegram is not configured.");
    return false;
  }

  await telegram("sendMessage", {
    chat_id: TELEGRAM_ADMIN_CHAT_ID,
    text: message,
    parse_mode: "HTML",
    ...extra
  });

  return true;
}

async function registerTelegramWebhook() {
  if (!TELEGRAM_BOT_TOKEN || !PUBLIC_BASE_URL) {
    console.log("Telegram webhook not registered: configure bot token and PUBLIC_BASE_URL.");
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
    ADD COLUMN IF NOT EXISTS second_stage_status VARCHAR(30)
  `);

  await pool.query(`
    ALTER TABLE gdf_applications
    ADD COLUMN IF NOT EXISTS age INTEGER
  `);

  await pool.query(`
    ALTER TABLE gdf_applications
    ADD COLUMN IF NOT EXISTS email VARCHAR(200)
  `);

  await pool.query(`
    ALTER TABLE gdf_applications
    ADD COLUMN IF NOT EXISTS current_job VARCHAR(150)
  `);

  await pool.query(`
    ALTER TABLE gdf_applications
    ADD COLUMN IF NOT EXISTS current_location VARCHAR(150)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS gdf_conversations_application_idx
    ON gdf_conversations(application_id, created_at)
  `);

  console.log("GDF PostgreSQL tables are ready.");
}

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      ok: true,
      database: "connected",
      projectTables: "gdf_applications and gdf_conversations",
      telegramConfigured: Boolean(TELEGRAM_BOT_TOKEN && TELEGRAM_ADMIN_CHAT_ID),
      telegramWebhookConfigured: Boolean(TELEGRAM_BOT_TOKEN && PUBLIC_BASE_URL)
    });
  } catch (error) {
    console.error("Health check error:", error.message);
    res.status(500).json({ ok: false, database: "disconnected" });
  }
});

/* FIRST APPLICATION */

app.post("/api/applications", applicationLimiter, async (req, res) => {
  try {
    const fullName = clean(req.body.fullName, 150);
    const phone = normalizePhone(req.body.phone);
    const district = clean(req.body.district, 120);
    const occupation = clean(req.body.occupation, 150);
    const amount = Number(req.body.amount);

    if (
      !fullName || !phone || !district ||
      !Number.isFinite(amount) || amount <= 0 || amount > 999999999999
    ) {
      return res.status(400).json({
        ok: false,
        message: "Please provide valid application information."
      });
    }

    const applicationId = crypto.randomUUID();
    const reference = generateReference();
    const privateToken = generateToken();

    await pool.query(
      `INSERT INTO gdf_applications
       (id, reference, full_name, phone, district, requested_amount,
        occupation, private_token_hash)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [
        applicationId,
        reference,
        fullName,
        phone,
        district,
        amount,
        occupation || null,
        hashToken(privateToken)
      ]
    );

    await addConversationMessage(
      applicationId,
      "system",
      "Your application has been received and is awaiting preliminary review."
    );

    const notification =
      `<b>NEW APPLICATION — FIRST REVIEW</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(reference)}\n` +
      `<b>Name:</b> ${escapeHtml(fullName)}\n` +
      `<b>Phone:</b> ${escapeHtml(phone)}\n` +
      `<b>District:</b> ${escapeHtml(district)}\n` +
      `<b>Amount requested:</b> UGX ${amount.toLocaleString("en-US")}\n` +
      `<b>Occupation:</b> ${escapeHtml(occupation || "Not provided")}\n\n` +
      `Review this application:`;

    await sendTelegram(notification, {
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
    });

    res.status(201).json({
      ok: true,
      reference,
      conversationToken: privateToken,
      message: "Your application has been received and is awaiting review."
    });

  } catch (error) {
    console.error("Application error:", error);
    res.status(500).json({
      ok: false,
      message: "Unable to submit your application. Please try again."
    });
  }
});

/* SECOND-STAGE STATUS */

app.get("/api/second-stage/:token", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, reference, status, second_stage_status
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) {
      return res.status(404).json({ ok: false, message: "Application not found." });
    }

    const application = result.rows[0];

    res.json({
      ok: true,
      status: application.status,
      secondStageStatus: application.second_stage_status || "not_submitted",
      reference: application.reference
    });
  } catch (error) {
    console.error("Second-stage status error:", error);
    res.status(500).json({ ok: false });
  }
});

/* SUBMIT SECOND-STAGE DETAILS */

app.post("/api/second-stage/:token", applicationLimiter, async (req, res) => {
  try {
    const tokenHash = hashToken(req.params.token);

    const found = await pool.query(
      `SELECT id, reference, full_name, status, second_stage_status
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [tokenHash]
    );

    if (!found.rowCount) {
      return res.status(404).json({ ok: false, message: "Application not found." });
    }

    const application = found.rows[0];

    if (application.status !== "accepted") {
      return res.status(403).json({
        ok: false,
        message: "The first review must be accepted before submitting these details."
      });
    }

    if (application.second_stage_status === "submitted" ||
        application.second_stage_status === "accepted" ||
        application.second_stage_status === "rejected") {
      return res.status(409).json({
        ok: false,
        message: "Your second-stage details have already been submitted."
      });
    }

    const age = Number(req.body.age);
    const email = clean(req.body.email, 200);
    const currentJob = clean(req.body.currentJob, 150);
    const location = clean(req.body.location, 150);
    const fullName = clean(req.body.fullName, 150);
    const phone = normalizePhone(req.body.phone);

    if (
      !fullName || !phone ||
      !Number.isInteger(age) || age < 18 || age > 120 ||
      !currentJob || !location ||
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
           second_stage_status = 'submitted'
       WHERE id = $7
         AND status = 'accepted'
         AND (second_stage_status IS NULL OR second_stage_status = 'not_submitted')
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
        message: "These details have already been submitted or the application status changed."
      });
    }

    await addConversationMessage(
      application.id,
      "system",
      "Your additional details have been submitted and are awaiting the second review."
    );

    const notification =
      `<b>SECOND-STAGE DETAILS — REVIEW REQUIRED</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Full names:</b> ${escapeHtml(fullName)}\n` +
      `<b>Phone:</b> ${escapeHtml(phone)}\n` +
      `<b>Age:</b> ${age}\n` +
      `<b>Email:</b> ${escapeHtml(email || "Not provided")}\n` +
      `<b>Current job:</b> ${escapeHtml(currentJob)}\n` +
      `<b>Location:</b> ${escapeHtml(location)}\n\n` +
      `Review the submitted details:`;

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

    res.json({
      ok: true,
      message: "Your details have been submitted for review."
    });

  } catch (error) {
    console.error("Second-stage submission error:", error);
    res.status(500).json({
      ok: false,
      message: "Unable to submit your details. Please try again."
    });
  }
});

/* PRIVATE CHAT */

app.get("/chat/:token", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id FROM gdf_applications WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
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
    const result = await pool.query(
      `SELECT id, reference, status, second_stage_status
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) return res.status(404).json({ ok: false });

    const application = result.rows[0];

    const messages = await pool.query(
      `SELECT sender, message, created_at
       FROM gdf_conversations
       WHERE application_id = $1
       ORDER BY created_at ASC`,
      [application.id]
    );

    res.json({
      ok: true,
      reference: application.reference,
      status: application.status,
      secondStageStatus: application.second_stage_status || "not_submitted",
      messages: messages.rows
    });
  } catch (error) {
    console.error("Chat loading error:", error);
    res.status(500).json({ ok: false });
  }
});

app.post("/api/chat/:token", messageLimiter, async (req, res) => {
  try {
    const message = cleanMessage(req.body.message, 10000);

    if (!message) {
      return res.status(400).json({ ok: false, message: "Message cannot be empty." });
    }

    const result = await pool.query(
      `SELECT id, reference, full_name, phone
       FROM gdf_applications
       WHERE private_token_hash = $1`,
      [hashToken(req.params.token)]
    );

    if (!result.rowCount) return res.status(404).json({ ok: false });

    const application = result.rows[0];

    await pool.query(
      `INSERT INTO gdf_conversations
       (application_id, sender, channel, message)
       VALUES ($1,'customer','website',$2)`,
      [application.id, message]
    );

    await sendTelegram(
      `<b>CUSTOMER MESSAGE</b>\n\n` +
      `<b>Reference:</b> ${escapeHtml(application.reference)}\n` +
      `<b>Name:</b> ${escapeHtml(application.full_name)}\n` +
      `<b>Phone:</b> ${escapeHtml(application.phone)}\n\n` +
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

    res.json({ ok: true, message: "Your message has been sent." });
  } catch (error) {
    console.error("Customer message error:", error);
    res.status(500).json({ ok: false, message: "Unable to send your message." });
  }
});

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
      const stageMatch = data.match(/^stage([12]):(accept|reject):([0-9a-f-]{36})$/i);

      if (stageMatch) {
        const stage = stageMatch[1];
        const decision = stageMatch[2];
        const applicationId = stageMatch[3];
        const accepted = decision === "accept";

        const result = await pool.query(
          `SELECT id, reference, status, second_stage_status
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

        if (stage === "1") {
          if (application.status !== "received") {
            await telegram("answerCallbackQuery", {
              callback_query_id: query.id,
              text: "This application has already been reviewed."
            });
            return;
          }

          await pool.query(
            `UPDATE gdf_applications SET status = $1 WHERE id = $2 AND status = 'received'`,
            [accepted ? "accepted" : "rejected", applicationId]
          );

          const notice = accepted
            ? "Your initial application has passed the preliminary review. You may now complete the additional details form. This is not a guarantee of financial assistance."
            : "Your initial application was not accepted at the preliminary review stage.";

          await addConversationMessage(applicationId, "system", notice);

        } else {
          if (application.status !== "accepted" ||
              application.second_stage_status !== "submitted") {
            await telegram("answerCallbackQuery", {
              callback_query_id: query.id,
              text: "These details are not awaiting review."
            });
            return;
          }

          await pool.query(
            `UPDATE gdf_applications
             SET second_stage_status = $1
             WHERE id = $2 AND second_stage_status = 'submitted'`,
            [accepted ? "accepted" : "rejected", applicationId]
          );

          const notice = accepted
            ? "Your additional details have passed the second review. The administrator will provide further information through this conversation. This does not guarantee payment."
            : "Your additional details were not accepted at the second review stage.";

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
          text: `${application.reference}: Stage ${stage} ${accepted ? "ACCEPTED" : "REJECTED"}.`
        });

        return;
      }

      if (data.startsWith("reply:")) {
        const applicationId = data.slice(6);

        const result = await pool.query(
          `SELECT id, reference, full_name
           FROM gdf_applications WHERE id = $1`,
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
        activeApplications.set(chatId, String(application.id));

        await telegram("answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Application selected."
        });

        await telegram("sendMessage", {
          chat_id: chatId,
          text:
            `You selected ${application.reference}.\n` +
            `Customer: ${application.full_name}\n\n` +
            `Type your reply and send it as an ordinary Telegram message.`
        });
        return;
      }

      if (data.startsWith("deliver:")) {
        const parts = data.split(":");
        const choice = parts[1];
        const applicationId = parts[2];
        const draftKey = `${chatId}:${query.message.message_id}`;
        const draft = replyDrafts.get(draftKey);

        if (!draft || draft.applicationId !== applicationId ||
            !["web", "both"].includes(choice)) {
          await telegram("answerCallbackQuery", {
            callback_query_id: query.id,
            text: "This reply has expired."
          });
          return;
        }

        const appResult = await pool.query(
          `SELECT id, reference FROM gdf_applications WHERE id = $1`,
          [applicationId]
        );

        if (!appResult.rowCount) {
          replyDrafts.delete(draftKey);
          await telegram("answerCallbackQuery", {
            callback_query_id: query.id,
            text: "Application not found."
          });
          return;
        }

        await pool.query(
          `INSERT INTO gdf_conversations
           (application_id, sender, channel, message)
           VALUES ($1,'admin',$2,$3)`,
          [applicationId, choice === "both" ? "both" : "website", draft.message]
        );

        replyDrafts.delete(draftKey);

        await telegram("answerCallbackQuery", {
          callback_query_id: query.id,
          text: "Reply saved."
        });

        await telegram("sendMessage", {
          chat_id: chatId,
          text: `Reply saved to the website conversation for ${appResult.rows[0].reference}.`
        });
        return;
      }

      await telegram("answerCallbackQuery", { callback_query_id: query.id });
      return;
    }

    if (update.message) {
      const message = update.message;
      const chatId = String(message.chat?.id || "");

      if (chatId !== TELEGRAM_ADMIN_CHAT_ID || message.from?.is_bot) return;

      const text = cleanMessage(message.text, 10000);
      if (!text || text.startsWith("/")) return;

      const applicationId = activeApplications.get(chatId);

      if (!applicationId) {
        await telegram("sendMessage", {
          chat_id: chatId,
          text: "First select an application by tapping its Reply button."
        });
        return;
      }

      const result = await pool.query(
        `SELECT reference FROM gdf_applications WHERE id = $1`,
        [applicationId]
      );

      if (!result.rowCount) {
        activeApplications.delete(chatId);
        await telegram("sendMessage", {
          chat_id: chatId,
          text: "Application not found. Select another application."
        });
        return;
      }

      const preview = await telegram("sendMessage", {
        chat_id: chatId,
        text:
          `YOUR REPLY FOR ${result.rows[0].reference}\n\n` +
          `${text}\n\nChoose where to save this message:`,
        reply_markup: {
          inline_keyboard: [
            [{
              text: "Send to Website",
              callback_data: `deliver:web:${applicationId}`
            }],
            [{
              text: "Send to Both",
              callback_data: `deliver:both:${applicationId}`
            }]
          ]
        }
      });

      replyDrafts.set(`${chatId}:${preview.message_id}`, {
        applicationId: String(applicationId),
        message: text
      });
    }
  } catch (error) {
    console.error("Telegram webhook processing error:", error.message);
  }
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`Application service running on port ${PORT}`);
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
