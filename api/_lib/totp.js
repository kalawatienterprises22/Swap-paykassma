const crypto = require("crypto");

function base32Encode(buffer) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0, output = "";
  for (const byte of buffer) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { output += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
  return output;
}
function base32Decode(input) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0; const bytes = [];
  for (const char of String(input).toUpperCase().replace(/=+$/,"").replace(/\s/g,"")) {
    const index = alphabet.indexOf(char);
    if (index < 0) throw new Error("Invalid authenticator secret");
    value = (value << 5) | index; bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(bytes);
}
function generateSecret() { return base32Encode(crypto.randomBytes(20)); }
function totp(secret, timestamp = Date.now()) {
  const counter = Math.floor(timestamp / 30000);
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac("sha1", base32Decode(secret)).update(msg).digest();
  const offset = digest[digest.length - 1] & 15;
  const binary = ((digest[offset] & 127) << 24) | ((digest[offset+1] & 255) << 16) |
    ((digest[offset+2] & 255) << 8) | (digest[offset+3] & 255);
  return String(binary % 1000000).padStart(6, "0");
}
function matchTotpStep(secret, code, timestamp = Date.now()) {
  const supplied = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(supplied)) return null;
  for (const drift of [-30000, 0, 30000]) {
    const step = Math.floor((timestamp + drift) / 30000);
    const expected = Buffer.from(totp(secret, (step * 30000) + 1));
    const actual = Buffer.from(supplied);
    if (expected.length === actual.length && crypto.timingSafeEqual(expected, actual)) return step;
  }
  return null;
}
function verifyTotp(secret, code, timestamp = Date.now()) {
  return matchTotpStep(secret, code, timestamp) !== null;
}
function encryptionKey() {
  const secret = process.env.JWT_SECRET;
  if (!secret) throw new Error("JWT_SECRET is not configured");
  return crypto.createHmac("sha256", secret).update("paykassma-merchant-totp-v1").digest();
}
function encryptSecret(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return "v1:" + iv.toString("hex") + ":" + cipher.getAuthTag().toString("hex") + ":" + encrypted.toString("hex");
}
function decryptSecret(value) {
  const parts = String(value || "").split(":");
  if (parts.length !== 4 || parts[0] !== "v1") throw new Error("Stored authenticator secret is invalid");
  const decipher = crypto.createDecipheriv("aes-256-gcm", encryptionKey(), Buffer.from(parts[1], "hex"));
  decipher.setAuthTag(Buffer.from(parts[2], "hex"));
  return Buffer.concat([decipher.update(Buffer.from(parts[3], "hex")), decipher.final()]).toString("utf8");
}
function recoveryHash(code) {
  return crypto.createHmac("sha256", encryptionKey()).update("recovery:" + String(code).replace(/-/g,"").toUpperCase()).digest("hex");
}
function createRecoveryCodes() {
  return Array.from({length:10}, () => {
    const raw = crypto.randomBytes(5).toString("hex").toUpperCase();
    return raw.slice(0,5) + "-" + raw.slice(5);
  });
}
function provisioningUri(secret, account) {
  const label = encodeURIComponent("Paykassma:" + String(account || "Merchant"));
  return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=Paykassma&algorithm=SHA1&digits=6&period=30";
}
module.exports = { generateSecret, verifyTotp, matchTotpStep, encryptSecret, decryptSecret, recoveryHash, createRecoveryCodes, provisioningUri };
