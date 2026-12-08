const { getPool } = require("./_lib/db");
const { verifyToken } = require("./_lib/auth");
const { sendJson, allowMethods } = require("./_lib/http");

const DEFAULTS = {
  language: "en",
  timezone: "Asia/Kolkata",
  theme: "light",
  tooltips: true
};
const TIMEZONES = new Set(["Asia/Kolkata", "UTC", "Asia/Dubai", "Europe/London", "America/New_York"]);

function readToken(req) {
  const header = req.headers.authorization || "";
  return header.startsWith("Bearer ") ? header.slice(7) : "";
}

module.exports = async (req, res) => {
  if (!allowMethods(req, res, ["GET", "PUT"])) return;

  let user;
  try {
    const token = readToken(req);
    if (!token) return sendJson(res, 401, { ok: false, message: "Authentication required" });
    user = verifyToken(token);
  } catch {
    return sendJson(res, 401, { ok: false, message: "Invalid or expired session" });
  }

  if (user.role !== "MERCHANT" || !user.sub) {
    return sendJson(res, 403, { ok: false, message: "Merchant access required" });
  }

  try {
    const pool = getPool();
    const active = await pool.query(
      "SELECT id FROM sp_users WHERE id=$1 AND role='MERCHANT' AND status='ACTIVE' LIMIT 1",
      [user.sub]
    );
    if (!active.rowCount) {
      return sendJson(res, 403, { ok: false, message: "Merchant account is not active" });
    }

    if (req.method === "GET") {
      const result = await pool.query(
        "SELECT language, timezone, theme, tooltips_enabled FROM sp_merchant_preferences WHERE merchant_id=$1 LIMIT 1",
        [user.sub]
      );
      const row = result.rows[0];
      return sendJson(res, 200, {
        ok: true,
        preferences: row ? {
          language: row.language,
          timezone: row.timezone,
          theme: row.theme,
          tooltips: row.tooltips_enabled
        } : DEFAULTS
      });
    }

    const body = req.body || {};
    const language = body.language;
    const timezone = body.timezone;
    const theme = body.theme;
    const tooltips = body.tooltips;
    if (!["en", "hi"].includes(language) || !TIMEZONES.has(timezone) ||
        !["light", "dark", "system"].includes(theme) || typeof tooltips !== "boolean") {
      return sendJson(res, 400, { ok: false, message: "Invalid merchant preferences" });
    }

    const saved = await pool.query(
      `INSERT INTO sp_merchant_preferences (merchant_id, language, timezone, theme, tooltips_enabled, updated_at)
       VALUES ($1,$2,$3,$4,$5,now())
       ON CONFLICT (merchant_id) DO UPDATE SET
         language=EXCLUDED.language,
         timezone=EXCLUDED.timezone,
         theme=EXCLUDED.theme,
         tooltips_enabled=EXCLUDED.tooltips_enabled,
         updated_at=now()
       RETURNING language, timezone, theme, tooltips_enabled`,
      [user.sub, language, timezone, theme, tooltips]
    );
    const row = saved.rows[0];
    return sendJson(res, 200, {
      ok: true,
      message: "Preferences saved to your merchant account",
      preferences: {
        language: row.language,
        timezone: row.timezone,
        theme: row.theme,
        tooltips: row.tooltips_enabled
      }
    });
  } catch (error) {
    console.error("Merchant settings API error:", error);
    return sendJson(res, 500, { ok: false, message: "Unable to load or save merchant preferences" });
  }
};
