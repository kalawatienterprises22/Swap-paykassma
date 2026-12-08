
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { getPool } = require("./_lib/db");
const { sendJson, allowMethods } = require("./_lib/http");
const { createToken, verifyAdminToken } = require("./_lib/auth");

module.exports = async (req, res) => {
  if (!allowMethods(req, res, ["POST"])) return;

  try {
    const { user_id, password, login_type, display_name } = req.body || {};

    if (login_type === "merchant_2fa_verify") {
      const challenge=String(req.body?.challenge_token||""), code=String(req.body?.code||"");
      let claims;
      try{claims=jwt.verify(challenge,process.env.JWT_SECRET,{issuer:"superpay",audience:"merchant-2fa"});}
      catch{return sendJson(res,401,{ok:false,message:"Security check expired. Please sign in again."});}
      if(claims.purpose!=="merchant_2fa"||claims.role!=="MERCHANT"||!claims.sub)
        return sendJson(res,401,{ok:false,message:"Invalid security verification"});
      const pool=getPool(), client=await pool.connect();
      let authenticatedUser=null;
      try{
        await client.query("BEGIN");
        const found=await client.query(
          `SELECT f.secret_enc,f.recovery_hashes,f.failed_attempts,f.locked_until,
                  u.id,u.user_id,u.display_name,u.password_hash,u.role,u.status,f.last_totp_step
           FROM sp_merchant_2fa f JOIN sp_users u ON u.id=f.merchant_id
           WHERE f.merchant_id=$1 AND f.enabled_at IS NOT NULL FOR UPDATE OF f`,
          [claims.sub]
        );
        if(!found.rowCount||found.rows[0].status!=="ACTIVE"||found.rows[0].role!=="MERCHANT"){
          await client.query("ROLLBACK");return sendJson(res,401,{ok:false,message:"Authenticator verification is unavailable. Sign in again."});
        }
        const row=found.rows[0];
        if(row.locked_until&&new Date(row.locked_until)>new Date()){
          await client.query("ROLLBACK");return sendJson(res,429,{ok:false,message:"Too many incorrect codes. Try again after 15 minutes."});
        }
        const {matchTotpStep,decryptSecret,recoveryHash}=require("./_lib/totp");
        let valid=false, usedRecovery=null, acceptedStep=null;
        try{acceptedStep=matchTotpStep(decryptSecret(row.secret_enc),code);valid=acceptedStep!==null&& (row.last_totp_step===null||acceptedStep>Number(row.last_totp_step));}catch{}
        if(!valid){
          const candidate=recoveryHash(code);
          if(Array.isArray(row.recovery_hashes)&&row.recovery_hashes.includes(candidate)){valid=true;usedRecovery=candidate;}
        }
        if(!valid){
          const attempts=Number(row.failed_attempts||0)+1;
          await client.query(
            "UPDATE sp_merchant_2fa SET failed_attempts=$2,locked_until=CASE WHEN $2>=5 THEN now()+interval '15 minutes' ELSE NULL END,updated_at=now() WHERE merchant_id=$1",
            [claims.sub,attempts]
          );
          await client.query("COMMIT");
          return sendJson(res,401,{ok:false,message:attempts>=5?"Too many incorrect codes. Try again after 15 minutes.":"Incorrect authenticator or recovery code."});
        }
        if(usedRecovery){
          await client.query(
            `UPDATE sp_merchant_2fa SET recovery_hashes=COALESCE((SELECT jsonb_agg(elem.code_hash) FROM jsonb_array_elements_text(recovery_hashes) AS elem(code_hash) WHERE elem.code_hash<>$2),'[]'::jsonb),
             failed_attempts=0,locked_until=NULL,updated_at=now() WHERE merchant_id=$1`,
            [claims.sub,usedRecovery]
          );
        }else{
          await client.query("UPDATE sp_merchant_2fa SET last_totp_step=$2,failed_attempts=0,locked_until=NULL,updated_at=now() WHERE merchant_id=$1",[claims.sub,acceptedStep]);
        }
        authenticatedUser=row;
        await client.query("COMMIT");
      }catch(error){await client.query("ROLLBACK");throw error;}
      finally{client.release();}
      const token=createToken(authenticatedUser,{mfaVerified:true});
      return sendJson(res,200,{ok:true,message:"Login successful",token,user:{
        id:authenticatedUser.id,user_id:authenticatedUser.user_id,display_name:authenticatedUser.display_name,role:authenticatedUser.role
      }});
    }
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
      return sendJson(res,200,{ok:true,token:createToken(user,{mfaVerified:true}),user:{id:user.id,user_id:user.user_id,display_name:user.display_name,role:user.role}});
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

    if (user.role === "MERCHANT") {
      const twoFactor=await getPool().query(
        "SELECT enabled_at FROM sp_merchant_2fa WHERE merchant_id=$1 AND enabled_at IS NOT NULL LIMIT 1",
        [user.id]
      );
      if(twoFactor.rowCount){
        const challenge_token=jwt.sign(
          {sub:user.id,role:"MERCHANT",purpose:"merchant_2fa"},
          process.env.JWT_SECRET,
          {expiresIn:"5m",issuer:"superpay",audience:"merchant-2fa"}
        );
        return sendJson(res,200,{ok:true,mfa_required:true,challenge_token,message:"Enter the 6-digit code from your authenticator app."});
      }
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
