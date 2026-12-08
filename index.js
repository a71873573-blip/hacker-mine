import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { Bot, webhookCallback } from "grammy";
import { registerCommands } from "./src/commands.js";

const token = process.env.TELEGRAM_BOT_TOKEN;
if (!token) {
console.error("Bot token missing");
process.exit(1);
}

const bot = new Bot(token);
registerCommands(bot);

const PORT = Number(process.env.PORT || 8080);
const mode = (process.env.TELEGRAM_MODE || "polling").trim().toLowerCase();

const RECEIVER = "UQB5rbMoOskQIYTvoCOCoEXrgHLQsUhqyIvpSbksCKPFJd6_";
const FEE_NANO = 100000000n;
const PAYMENT_MAX_AGE = 15 * 60;

const STORE_FILE = path.join(process.cwd(), "verify-store.json");

let store = { users: {}, usedTx: {} };

try {
if (fs.existsSync(STORE_FILE)) {
store = JSON.parse(fs.readFileSync(STORE_FILE, "utf8"));
if (!store.users) store.users = {};
if (!store.usedTx) store.usedTx = {};
}
} catch (e) {
console.error("Store load error:", e);
}

function saveStore() {
try {
fs.writeFileSync(STORE_FILE, JSON.stringify(store, null, 2));
} catch (e) {
console.error("Store save error:", e);
}
}

// Normalize TON friendly and raw addresses
function normalizeAddress(address) {
if (!address || typeof address !== "string") return null;

try {
if (address.includes(":")) {
const [wc, hex] = address.split(":");
if (!/^-?\d+$/.test(wc) || !/^[a-fA-F0-9]{64}$/.test(hex))
return null;

return `${Number(wc)}:${hex.toLowerCase()}`;
}

const b64 = address
.replace(/-/g, "+")
.replace(/_/g, "/");

const data = Buffer.from(b64, "base64");

if (data.length !== 36) return null;

const wc = data.readInt8(1);
const hex = data.subarray(2, 34).toString("hex");

return `${wc}:${hex}`;
} catch {
return null;
}
}

// Validate Telegram Mini App initData
function validateTelegram(initData) {
if (!initData || typeof initData !== "string") return null;

try {
const params = new URLSearchParams(initData);
const receivedHash = params.get("hash");
const authDate = Number(params.get("auth_date"));

if (!receivedHash || !authDate) return null;

if (Date.now() / 1000 - authDate > 86400) return null;

const entries = [];

for (const [key, value] of params.entries()) {
if (key !== "hash") entries.push(`${key}=${value}`);
}

entries.sort();

const dataCheckString = entries.join("\n");

const secretKey = crypto
.createHmac("sha256", "WebAppData")
.update(token)
.digest();

const calculatedHash = crypto
.createHmac("sha256", secretKey)
.update(dataCheckString)
.digest("hex");

const a = Buffer.from(calculatedHash, "hex");
const b = Buffer.from(receivedHash, "hex");

if (a.length !== b.length) return null;

if (!crypto.timingSafeEqual(a, b)) return null;

const userText = params.get("user");
if (!userText) return null;

const user = JSON.parse(userText);

if (!user.id) return null;

return user;
} catch (e) {
console.error("Telegram validation error:", e);
return null;
}
}

async function checkPayment(walletAddress) {
const wallet = normalizeAddress(walletAddress);
const receiver = normalizeAddress(RECEIVER);

if (!wallet || !receiver) return null;

try {
const url =
"https://tonapi.io/v2/accounts/" +
encodeURIComponent(RECEIVER) +
"/transactions?limit=30";

const response = await fetch(url, {
headers: { Accept: "application/json" },
signal: AbortSignal.timeout(15000)
});

if (!response.ok) {
console.error("TONAPI error:", response.status);
return null;
}

const data = await response.json();
const transactions = data.transactions || [];
const now = Math.floor(Date.now() / 1000);

for (const tx of transactions) {
const msg = tx.in_msg;
if (!msg) continue;

if (!tx.hash) continue;
if (store.usedTx[tx.hash]) continue;

if (!msg.source || !msg.destination) continue;

if (normalizeAddress(msg.source) !== wallet) continue;
if (normalizeAddress(msg.destination) !== receiver) continue;

const value = BigInt(msg.value || "0");
if (value < FEE_NANO) continue;

if (!tx.utime) continue;
if (now - Number(tx.utime) > PAYMENT_MAX_AGE) continue;
if (Number(tx.utime) > now + 60) continue;

return tx;
}

return null;
} catch (e) {
console.error("Payment check error:", e);
return null;
}
}

async function handleVerify(req, res) {
try {
let body = "";

for await (const chunk of req) {
body += chunk;

if (body.length > 100000) {
res.writeHead(413);
return res.end(JSON.stringify({ verified: false }));
}
}

const data = JSON.parse(body || "{}");

const telegramUser = validateTelegram(data.initData);
if (!telegramUser) {
res.writeHead(401, { "Content-Type": "application/json" });
return res.end(JSON.stringify({
verified: false,
error: "Telegram authentication failed"
}));
}

const wallet = normalizeAddress(data.address);
if (!wallet) {
res.writeHead(400, { "Content-Type": "application/json" });
return res.end(JSON.stringify({ verified: false }));
}

const userId = String(telegramUser.id);

// Already verified
const existing = store.users[userId];

if (existing && existing.verified) {
if (existing.wallet !== wallet) {
res.writeHead(403, { "Content-Type": "application/json" });
return res.end(JSON.stringify({
verified: false,
error: "Different wallet"
}));
}

res.writeHead(200, { "Content-Type": "application/json" });
return res.end(JSON.stringify({ verified: true }));
}

// A wallet already registered to another Telegram user
for (const id of Object.keys(store.users)) {
const entry = store.users[id];

if (id !== userId && entry.wallet === wallet && entry.verified) {
res.writeHead(403, { "Content-Type": "application/json" });
return res.end(JSON.stringify({
verified: false,
error: "Wallet already used"
}));
}
}

const tx = await checkPayment(data.address);

if (!tx) {
res.writeHead(200, { "Content-Type": "application/json" });
return res.end(JSON.stringify({ verified: false }));
}

// One transaction can only activate one account
store.usedTx[tx.hash] = userId;

store.users[userId] = {
verified: true,
wallet,
tx: tx.hash,
time: Date.now()
};

saveStore();

console.log("Verified Telegram user:", userId);

res.writeHead(200, { "Content-Type": "application/json" });
return res.end(JSON.stringify({ verified: true }));

} catch (e) {
console.error("Verify endpoint error:", e);
res.writeHead(500, { "Content-Type": "application/json" });
return res.end(JSON.stringify({ verified: false }));
}
}

const server = http.createServer(async (req, res) => {
const pathname = new URL(req.url, "http://localhost").pathname;

// Bot username for the mini app
if (req.method === "GET" && pathname === "/api/bot") {
try {
const me = await bot.api.getMe();
res.writeHead(200, {
"Content-Type": "application/json; charset=utf-8",
"Access-Control-Allow-Origin": "*"
});
return res.end(JSON.stringify({ username: me.username }));
} catch (e) {
console.error("getMe error:", e.message);
res.writeHead(502, { "Content-Type": "application/json" });
return res.end(JSON.stringify({ username: null }));
}
}

// Health check
if (req.method === "GET" && pathname === "/health") {
res.writeHead(200, { "Content-Type": "text/plain" });
return res.end("OK");
}

// Payment verification
if (req.method === "POST" && pathname === "/verify") {
return handleVerify(req, res);
}

// Telegram webhook
if (req.method === "POST" && pathname === "/telegram" && mode === "webhook") {
return webhookCallback(bot, "http")(req, res);
}

// Website files
if (req.method === "GET") {
const files = {
"/": ["index.html", "text/html; charset=utf-8"],
"/index.html": ["index.html", "text/html; charset=utf-8"],
"/tonconnect-manifest.json": [
"tonconnect-manifest.json",
"application/json; charset=utf-8"
],
"/icon.png": ["icon.png", "image/png"],
"/vendor-three.js": ["vendor-three.js", "text/javascript; charset=utf-8"],
"/char3d.glb": ["char3d.glb", "model/gltf-binary"]
};

const item = files[pathname];

if (!item) {
res.writeHead(404);
return res.end("Not found");
}

try {
const file = fs.readFileSync(
path.join(process.cwd(), item[0])
);

res.writeHead(200, { "Content-Type": item[1] });
return res.end(file);
} catch (e) {
console.error("File error:", e);
res.writeHead(404);
return res.end("File not found");
}
}

res.writeHead(404);
res.end("Not found");
});

server.listen(PORT, () => {
console.log("Web server running on port", PORT);
});

bot.catch(err => console.error("Bot error:", err));

async function main() {
const me = await bot.api.getMe();
console.log("Bot started:", me.username);

if (mode === "webhook") {
const url = process.env.WEBHOOK_URL;
const secret = process.env.WEBHOOK_SECRET || undefined;

await bot.api.setWebhook(`${url}/telegram`, {
secret_token: secret
});

console.log("Webhook enabled");
return;
}

await bot.api.deleteWebhook().catch(() => {});
await bot.start();
}

main().catch(err => console.error("Startup error:", err));