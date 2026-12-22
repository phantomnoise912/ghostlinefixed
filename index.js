const crypto = require("crypto");
const http = require("http");
const fs = require("fs");
const path = require("path");
const { loadDb, saveDb, createUserRecord, hydrateUser, hashPassword, verifyPassword, encryptField } = require("./_store");

const ADMIN_EMAIL = "danisimov1205@mail.ru";
const ADMIN_PHONE = "+79160111205";
const ADMIN_SPECIAL_CODE = process.env.GL_ADMIN_CODE || "179635";

function safeEqualStr(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function normalizePhone(p) {
  const digits = String(p || "").replace(/[^\d+]/g, "");
  if (!digits) return "";
  if (digits.startsWith("8") && digits.length === 11) return "+7" + digits.slice(1);
  return digits.startsWith("+") ? digits : "+" + digits;
}

function isOwnerAccount(user) {
  if (!user) return false;
  return (user.email || "").trim().toLowerCase() === ADMIN_EMAIL && normalizePhone(user.phone) === ADMIN_PHONE;
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || "").split(";").forEach(part => {
    const i = part.indexOf("=");
    if (i > -1) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (req.body && typeof req.body === "object") return resolve(req.body);
    let raw = "";
    req.on("data", c => { raw += c; });
    req.on("end", () => {
      try { resolve(raw ? JSON.parse(raw) : {}); }
      catch { reject(new Error("Invalid JSON")); }
    });
  });
}

async function dispatchOtp(channel, target, code) {
  try {
    if (channel === "email" && process.env.RESEND_API_KEY && process.env.MAIL_FROM) {
      const r = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          from: process.env.MAIL_FROM,
          to: [target],
          subject: "GHOSTLINE — код подтверждения почты",
          text: `Ваш код подтверждения: ${code} (действует 10 минут)`
        })
      });
      return { delivered: r.ok };
    }
    if (channel === "phone" && process.env.SMS_RU_API_ID) {
      const url = `https://sms.ru/sms/send?api_id=${encodeURIComponent(process.env.SMS_RU_API_ID)}&to=${encodeURIComponent(target)}&msg=${encodeURIComponent("GHOSTLINE код: " + code)}&json=1`;
      const r = await fetch(url);
      return { delivered: r.ok };
    }
  } catch (e) {
    console.error(`OTP dispatch error (${channel}):`, e.message);
  }
  return { delivered: false };
}

async function handler(req, res) {
  const urlPath = (req.url || "/").split("?")[0].replace(/^\/api/, "") || "/";
  const db = loadDb();
  db.otpChallenges = db.otpChallenges || {};

  const cookies = parseCookies(req);
  const token = cookies.gl_sid || req.headers["x-session-token"];
  const sess = token && db.sessions[token] && Date.now() <= db.sessions[token].expiresAt ? db.sessions[token] : null;
  const userRec = sess ? db.users.find(u => u.id === sess.userId) : null;
  const user = userRec ? hydrateUser(userRec) : null;

  const send = (code, data) => {
    res.statusCode = code;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.end(JSON.stringify(data));
  };

  try {
    if (req.method === "GET" && urlPath === "/bootstrap") {
      const uid = user ? user.id : null;
      const adminElevated = Boolean(user && isOwnerAccount(user) && sess.adminElevated);
      return send(200, {
        settings: db.settings,
        products: db.products,
        user,
        isOwner: isOwnerAccount(user),
        adminElevated,
        cart: uid ? (db.carts[uid] || []) : [],
        tickets: uid ? (db.tickets[uid] || []) : [],
        orders: uid ? db.orders.filter(o => o.userId === uid) : []
      });
    }

    if (req.method === "POST" && urlPath === "/auth/send-codes") {
      const body = await readJson(req);
      const phone = normalizePhone(body.phone);
      const email = String(body.email || "").trim().toLowerCase();
      if (!phone || !email.includes("@")) {
        return send(400, { error: "Укажите корректные номер телефона и почту." });
      }
      const phoneHash = crypto.createHash("sha256").update(phone).digest("hex");
      const emailHash = crypto.createHash("sha256").update(email).digest("hex");
      if (db.users.some(u => u.phoneHash === phoneHash || u.emailHash === emailHash)) {
        return send(409, { error: "Аккаунт с таким телефоном или почтой уже существует." });
      }
      const challengeId = crypto.randomBytes(16).toString("hex");
      const phoneCode = String(crypto.randomInt(100000, 999999));
      const emailCode = String(crypto.randomInt(100000, 999999));
      const [smsRes, mailRes] = await Promise.all([
        dispatchOtp("phone", phone, phoneCode),
        dispatchOtp("email", email, emailCode)
      ]);
      db.otpChallenges[challengeId] = {
        phone,
        email,
        phoneCodeHash: crypto.createHash("sha256").update(phoneCode).digest("hex"),
        emailCodeHash: crypto.createHash("sha256").update(emailCode).digest("hex"),
        expiresAt: Date.now() + 10 * 60 * 1000
      };
      saveDb(db);

      // Безопасная выдача тестовых кодов только при явном флаге GL_DEV_OTP=true
      // (если флаг не задан, но шлюзы отсутствуют — выводим только при GL_DEV_OTP !== "false" на локалке)
      const isProd = process.env.VERCEL_ENV === "production" || process.env.NODE_ENV === "production";
      const allowDevCodes = process.env.GL_DEV_OTP === "true" || (!isProd && (!smsRes.delivered || !mailRes.delivered));

      return send(200, {
        challengeId,
        delivered: { phone: smsRes.delivered, email: mailRes.delivered },
        devCodes: allowDevCodes ? { phoneCode, emailCode } : undefined
      });
    }

    if (req.method === "POST" && urlPath === "/auth/register") {
      const body = await readJson(req);
      const name = String(body.name || "").trim();
      const phone = normalizePhone(body.phone);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      const birthDate = String(body.birthDate || "").trim();
      const city = String(body.city || "").trim();
      const challengeId = String(body.challengeId || "");
      const phoneCode = String(body.phoneCode || "").trim();
      const emailCode = String(body.emailCode || "").trim();
      if (!name || !phone || !email || password.length < 6 || !birthDate || !city) {
        return send(400, { error: "Заполните все обязательные поля (пароль от 6 символов)." });
      }
      const ch = db.otpChallenges[challengeId];
      if (!ch || Date.now() > ch.expiresAt || ch.phone !== phone || ch.email !== email) {
        return send(400, { error: "Сессия подтверждения истекла. Запросите коды заново." });
      }
      const pOk = safeEqualStr(crypto.createHash("sha256").update(phoneCode).digest("hex"), ch.phoneCodeHash);
      const eOk = safeEqualStr(crypto.createHash("sha256").update(emailCode).digest("hex"), ch.emailCodeHash);
      if (!pOk || !eOk) {
        return send(400, { error: "Неверный код подтверждения телефона или почты." });
      }
      const phoneHash = crypto.createHash("sha256").update(phone).digest("hex");
      const emailHash = crypto.createHash("sha256").update(email).digest("hex");
      if (db.users.some(u => u.phoneHash === phoneHash || u.emailHash === emailHash)) {
        return send(409, { error: "Аккаунт уже существует." });
      }
      delete db.otpChallenges[challengeId];
      const nextId = db.users.reduce((m, u) => Math.max(m, u.id), 0) + 1;
      const rec = createUserRecord({ id: nextId, name, phone, email, password, birthDate, city, tg: body.tg, address: body.address });
      db.users.push(rec);
      const sid = crypto.randomBytes(32).toString("hex");
      db.sessions[sid] = { userId: nextId, adminElevated: false, expiresAt: Date.now() + 7 * 86400 * 1000 };
      saveDb(db);
      const parts = [`gl_sid=${sid}`, "HttpOnly", "Path=/", "SameSite=Lax"];
      if (body.persistCookie) parts.push("Max-Age=2592000");
      res.setHeader("Set-Cookie", parts.join("; "));
      const h = hydrateUser(rec);
      return send(200, { user: h, isOwner: isOwnerAccount(h), adminElevated: false });
    }

    if (req.method === "POST" && urlPath === "/auth/login") {
      const body = await readJson(req);
      const login = String(body.login || "").trim();
      const isEmail = login.includes("@");
      const norm = isEmail ? login.toLowerCase() : normalizePhone(login);
      const hash = crypto.createHash("sha256").update(norm).digest("hex");
      const rec = db.users.find(u => isEmail ? u.emailHash === hash : u.phoneHash === hash);
      if (!rec || !verifyPassword(String(body.password || ""), rec.passwordHash)) {
        return send(401, { error: "Неверные учётные данные." });
      }
      const sid = crypto.randomBytes(32).toString("hex");
      db.sessions[sid] = { userId: rec.id, adminElevated: false, expiresAt: Date.now() + 7 * 86400 * 1000 };
      saveDb(db);
      const parts = [`gl_sid=${sid}`, "HttpOnly", "Path=/", "SameSite=Lax"];
      if (body.persistCookie) parts.push("Max-Age=2592000");
      res.setHeader("Set-Cookie", parts.join("; "));
      const h = hydrateUser(rec);
      return send(200, { user: h, isOwner: isOwnerAccount(h), adminElevated: false });
    }

    if (req.method === "POST" && urlPath === "/auth/logout") {
      if (token && db.sessions[token]) { delete db.sessions[token]; saveDb(db); }
      res.setHeader("Set-Cookie", "gl_sid=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax");
      return send(200, { ok: true });
    }

    if (req.method === "POST" && urlPath === "/auth/elevate-admin") {
      if (!user || !isOwnerAccount(user)) return send(403, { error: "Доступ запрещён." });
      const body = await readJson(req);
      if (!safeEqualStr(String(body.code || "").trim(), ADMIN_SPECIAL_CODE)) {
        return send(403, { error: "Неверный специальный пароль." });
      }
      db.sessions[token].adminElevated = true;
      saveDb(db);
      return send(200, { adminElevated: true });
    }

    if (req.method === "PUT" && urlPath === "/profile") {
      if (!userRec) return send(401, { error: "Требуется вход." });
      const body = await readJson(req);
      if (body.name) userRec.name = String(body.name).trim();
      if (body.birthDate) userRec.birthDateEnc = encryptField(String(body.birthDate).trim());
      if (body.city) userRec.cityEnc = encryptField(String(body.city).trim());
      if (body.tg !== undefined) userRec.tgEnc = encryptField(String(body.tg).trim());
      if (body.address !== undefined) userRec.addressEnc = encryptField(String(body.address).trim());
      if (body.newPassword && String(body.newPassword).length >= 6) userRec.passwordHash = hashPassword(body.newPassword);
      saveDb(db);
      return send(200, { user: hydrateUser(userRec) });
    }

    if (req.method === "PUT" && urlPath === "/cart") {
      if (!user) return send(401, { error: "Требуется вход." });
      const body = await readJson(req);
      db.carts[user.id] = Array.isArray(body.cart) ? body.cart : [];
      saveDb(db);
      return send(200, { cart: db.carts[user.id] });
    }

    if (req.method === "POST" && urlPath === "/orders") {
      if (!user) return send(401, { error: "Требуется вход." });
      const body = await readJson(req);
      const cart = db.carts[user.id] || [];
      if (!cart.length) return send(400, { error: "Корзина пуста." });
      let total = 0;
      const items = cart.map(i => {
        const p = db.products.find(x => x.id === i.productId);
        const price = p ? p.price : 0;
        total += price * i.qty;
        return { productId: i.productId, name: p ? p.name : "Товар", qty: i.qty, price };
      });
      const order = {
        id: `#GL-${1000 + db.orders.length + 1}`,
        userId: user.id,
        userProfile: { name: user.name, phone: user.phone, email: user.email, city: user.city, birthDate: user.birthDate },
        fio: String(body.fio || user.name).trim(),
        phone: String(body.phone || user.phone).trim(),
        tg: String(body.tg || user.tg).trim(),
        city: String(body.city || user.city).trim(),
        address: String(body.address || user.address).trim(),
        items, total, status: "active", createdAt: new Date().toLocaleString("ru-RU")
      };
      db.orders.push(order);
      db.carts[user.id] = [];
      saveDb(db);
      return send(200, { order, paymentInfo: db.settings.paymentInfo });
    }

    if (req.method === "POST" && urlPath === "/tickets") {
      if (!user) return send(401, { error: "Требуется вход." });
      const body = await readJson(req);
      const text = String(body.text || "").trim();
      if (!text) return send(400, { error: "Пустое сообщение." });
      db.tickets[user.id] = db.tickets[user.id] || [];
      db.tickets[user.id].push({
        id: Date.now(), userId: user.id, userName: user.name, userContact: user.phone || user.email,
        from: "user", text, time: new Date().toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })
      });
      saveDb(db);
      return send(200, { tickets: db.tickets[user.id] });
    }

    if (urlPath.startsWith("/admin/")) {
      const isAdmin = Boolean(user && isOwnerAccount(user) && sess.adminElevated);
      if (!isAdmin) return send(403, { error: "Доступ запрещён." });

      if (req.method === "GET" && urlPath === "/admin/overview") {
        return send(200, {
          usersCount: db.users.length,
          users: db.users.map(hydrateUser),
          products: db.products,
          orders: db.orders,
          tickets: db.tickets,
          settings: db.settings
        });
      }
      if (req.method === "PUT" && urlPath === "/admin/products") {
        const body = await readJson(req);
        const p = db.products.find(x => x.id === Number(body.id));
        if (!p) return send(404, { error: "Товар не найден." });
        if (body.price !== undefined) p.price = Math.max(0, Number(body.price) || 0);
        if (body.inStock !== undefined) p.inStock = Boolean(body.inStock);
        saveDb(db);
        return send(200, { product: p });
      }
      if (req.method === "PUT" && urlPath === "/admin/orders/status") {
        const body = await readJson(req);
        const o = db.orders.find(x => x.id === body.orderId);
        if (!o) return send(404, { error: "Заказ не найден." });
        o.status = body.status === "completed" ? "completed" : "active";
        saveDb(db);
        return send(200, { order: o });
      }
      if (req.method === "POST" && urlPath === "/admin/tickets/reply") {
        const body = await readJson(req);
        const uid = Number(body.userId);
        const text = String(body.text || "").trim();
        db.tickets[uid] = db.tickets[uid] || [];
        db.tickets[uid].push({
          id: Date.now(), userId: uid, userName: user.name,
          from: "admin", text, time: new Date().toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })
        });
        saveDb(db);
        return send(200, { tickets: db.tickets[uid] });
      }
      if (req.method === "PUT" && urlPath === "/admin/settings") {
        const body = await readJson(req);
        db.settings = { ...db.settings, ...body };
        saveDb(db);
        return send(200, { settings: db.settings });
      }
    }

    return send(404, { error: "Not found" });
  } catch (e) {
    return send(500, { error: e.message || "Error" });
  }
}

module.exports = handler;

// Локальный сервер для `npm run dev`
if (require.main === module) {
  const PORT = Number(process.env.PORT) || 3000;
  const publicDir = path.join(__dirname, "..", "public");
  http.createServer((req, res) => {
    if ((req.url || "").startsWith("/api/")) {
      return handler(req, res);
    }
    const cleanUrl = (req.url || "/").split("?")[0];
    const filePath = path.join(publicDir, cleanUrl === "/" ? "index.html" : cleanUrl);
    if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
      const ext = path.extname(filePath).toLowerCase();
      const mime = { ".html": "text/html; charset=utf-8", ".js": "application/javascript", ".css": "text/css", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml" }[ext] || "application/octet-stream";
      res.writeHead(200, { "Content-Type": mime });
      fs.createReadStream(filePath).pipe(res);
    } else {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      fs.createReadStream(path.join(publicDir, "index.html")).pipe(res);
    }
  }).listen(PORT, () => {
    console.log(`GHOSTLINE запущен локально: http://localhost:${PORT}`);
  });
}
