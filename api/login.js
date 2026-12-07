
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { getPool } = require("./_lib/db");
const { sendJson, allowMethods } = require("./_lib/http");
const { createToken, verifyAdminToken } = require("./_lib/auth");

module.exports = async (req, res) => {
  if (!allowMethods(req, res, ["POST"])) return;

  try {
    const { user_id, password, login_type, display_name } = req.body || {};
    if (login_type === "app_dashboard_exchange") {
      const ticket=String(req.body?.ticket||"");
      if(!/^[a-f0-9]{64}$/i.test(ticket)) return sendJson(res,400,{ok:false,message:"Invalid dashboard link"});
      const hash=crypto.createHash("sha256").update(ticket).digest("hex");
      const claimed=await getPool().query(
        `WITH claimed AS (
           UPDATE sp_app_dashboard_tickets
           SET used_at=now()
           WHERE ticket_hash=$1 AND used_at IS NULL AND expires_at>now()
           RETURNING merchant_id
         )
         SELECT u.id,u.user_id,u.display_name,u.role,u.status
         FROM claimed c JOIN sp_users u ON u.id=c.merchant_id
         WHERE u.role='MERCHANT' AND u.status='ACTIVE'`,
        [hash]
      );
      if(!claimed.rowCount) return sendJson(res,410,{ok:false,message:"Dashboard link expired or already used. Return to the APK and tap Open Merchant Dashboard again."});
      const user=claimed.rows[0];
      return sendJson(res,200,{ok:true,token:createToken(user),user:{id:user.id,user_id:user.user_id,display_name:user.display_name,role:user.role}});
    }

    if (login_type === "app_dashboard_ticket") {
      const header=req.headers.authorization||"";
      const bearer=header.startsWith("Bearer ")?header.slice(7):"";
      if(!bearer) return sendJson(res,401,{ok:false,message:"Merchant APK login required"});
      let actor;
      try{actor=await verifyAdminToken(bearer)}catch{return sendJson(res,401,{ok:false,message:"Merchant session expired. Please sign in again."})}
      if(actor.role!=="MERCHANT") return sendJson(res,403,{ok:false,message:"Only Merchant accounts can open this dashboard"});
      const raw=crypto.randomBytes(32).toString("hex");
      const hash=crypto.createHash("sha256").update(raw).digest("hex");
      await getPool().query(
        "INSERT INTO sp_app_dashboard_tickets(ticket_hash,merchant_id,expires_at) VALUES($1,$2,now()+interval '90 seconds')",
        [hash,actor.sub]
      );
      const requestHost=String(req.headers["x-forwarded-host"]||req.headers.host||"").split(",")[0].trim().toLowerCase();
      if(!/^swappaykassma(?:-[a-z0-9-]+)?\.vercel\.app$/.test(requestHost) && requestHost!=="swappaykassma.vercel.app") {
        return sendJson(res,400,{ok:false,message:"Dashboard link can only be created from the official Paykassma website"});
      }
      return sendJson(res,200,{ok:true,url:"https://"+requestHost+"/app-dashboard.html?ticket="+raw,expires_in_seconds:90});
    }

    // Gaming/ParixBet authentication belongs to its own deployment, never Paykassma.
    if (process.env.PAYKASSMA_ONLY === "1" && ["gaming_admin", "gaming_register", "gaming"].includes(login_type)) {
      return sendJson(res, 404, { ok: false, message: "Gaming login is not available on the Paykassma platform." });
    }

    if (
      !["standard", "super_admin"].includes(login_type) ||
      typeof user_id !== "string" ||
      typeof password !== "string" ||
      !user_id.trim() ||
      !password
    ) {
      return sendJson(res, 400, {
        ok: false,
        message: "User ID and password are required"
      });
    }

    const result = await getPool().query(
      `SELECT id, user_id, display_name, password_hash, role, status
       FROM sp_users
       WHERE LOWER(user_id) = LOWER($1)
       LIMIT 1`,
      [user_id.trim()]
    );

    if (!result.rows.length) {
      return sendJson(res, 401, {
        ok: false,
        message: "Invalid User ID or password"
      });
    }

    const user = result.rows[0];

    if (user.status !== "ACTIVE") {
      return sendJson(res, 403, {
        ok: false,
        message: "Account is inactive"
      });
    }

    const valid = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!valid) {
      return sendJson(res, 401, {
        ok: false,
        message: "Invalid User ID or password"
      });
    }

    if (login_type === "super_admin" && user.role !== "SUPER_ADMIN") {
      return sendJson(res, 403, { ok: false, message: "This account is not a Super Admin account. Use the normal login." });
    }
    if (login_type === "standard" && user.role === "SUPER_ADMIN") {
      return sendJson(res, 403, { ok: false, message: "Super Admin must use the separate Super Admin Login." });
    }

    const token = createToken(user);

    return sendJson(res, 200, {
      ok: true,
      message: "Login successful",
      token,
      user: {
        id: user.id,
        user_id: user.user_id,
        display_name: user.display_name,
        role: user.role
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return sendJson(res, 500, {
      ok: false,
      message: "Login service unavailable"
    });
  }
};
