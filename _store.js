const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const DB_FILE = process.env.GL_DB_PATH || path.join("/tmp", "ghostline_vercel_db.json");
const MASTER_KEY = crypto
  .createHash("sha256")
  .update(process.env.GL_MASTER_KEY || "ghostline-default-dev-key-change-in-vercel-env")
  .digest();

function encryptField(plainText) {
  if (plainText === null || plainText === undefined || plainText === "") return "";
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", MASTER_KEY, iv);
  const enc = Buffer.concat([cipher.update(String(plainText), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString("base64")}:${tag.toString("base64")}:${enc.toString("base64")}`;
}

function decryptField(payload) {
  if (!payload || !String(payload).startsWith("enc:v1:")) return payload || "";
  try {
    const [, , ivB64, tagB64, dataB64] = String(payload).split(":");
    const iv = Buffer.from(ivB64, "base64");
    const tag = Buffer.from(tagB64, "base64");
    const data = Buffer.from(dataB64, "base64");
    const decipher = crypto.createDecipheriv("aes-256-gcm", MASTER_KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
  } catch {
    return "[DECRYPT_ERROR]";
  }
}

function hashPassword(password, salt = null) {
  const s = salt || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(password), s, 64).toString("hex");
  return `${s}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, keyHex] = stored.split(":");
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(keyHex, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

const DEFAULT_PRODUCTS = [
  { id: 1, name: "Pafos", category: "disposables", isTop: true, badge: "Хит", specs: "Компактное устройство • Насыщенная вкусопередача", price: 1000, inStock: true },
  { id: 2, name: "Puffmi", category: "disposables", isTop: false, badge: "Оригинал", specs: "Лёгкий корпус • Стабильная тяга", price: 1000, inStock: true },
  { id: 3, name: "WAKA Black", category: "disposables", isTop: false, badge: "Оригинал", specs: "Насыщенная вкусопередача • Dual Mesh", price: 1000, inStock: true },
  { id: 4, name: "WAKA Metal", category: "disposables", isTop: false, badge: "Оригинал", specs: "Металлический корпус • Повышенный ресурс", price: 1000, inStock: true },
  { id: 5, name: "Puffmi без дыма", category: "disposables", isTop: false, badge: "Компакт", specs: "Ультракомпактный форм-фактор • Минимальный пар", price: 1000, inStock: true },
  { id: 6, name: "WAKA с экраном", category: "disposables", isTop: false, badge: "Дисплей", specs: "Индикация заряда и остатка жидкости", price: 1000, inStock: true },
  { id: 7, name: "Vaporesso XROS 4 Mini", category: "pods", isTop: false, badge: "COREX 2.0", specs: "1000 мАч • Совместимость со всеми картриджами XROS", price: 1000, inStock: true },
  { id: 8, name: "Vaporesso XROS 4", category: "pods", isTop: false, badge: "COREX 2.0", specs: "1000 мАч • Регулировка обдува и 3 режима мощности", price: 1000, inStock: true },
  { id: 9, name: "Vaporesso XROS 5", category: "pods", isTop: false, badge: "Новинка", specs: "1500 мАч • Быстрая зарядка • Совместимость XROS", price: 1000, inStock: true },
  { id: 10, name: "Vaporesso XROS 5 Mini", category: "pods", isTop: false, badge: "Новинка", specs: "1500 мАч • Компактный корпус • Плавный обдув", price: 1000, inStock: true },
  { id: 11, name: "Smoant Pasito 2", category: "pods", isTop: false, badge: "Классика", specs: "2500 мАч • Мощность до 80 Вт • Информативный дисплей", price: 1000, inStock: true },
  { id: 12, name: "Smoant Pasito 3", category: "pods", isTop: false, badge: "Новинка", specs: "Обновлённая плата • Регулировка мощности", price: 1000, inStock: true },
  { id: 13, name: "Smoant Knight 80", category: "pods", isTop: false, badge: "До 80 Вт", specs: "Сменный АКБ 18650 • Испарители серии K", price: 1000, inStock: true },
  { id: 14, name: "GeekVape Aegis Hero 2", category: "pods", isTop: false, badge: "IP68", specs: "Защита от воды, пыли и ударов • Надёжная плата", price: 1000, inStock: true },
  { id: 15, name: "VOOPOO Drag 5", category: "pods", isTop: false, badge: "GENE.TT", specs: "Два АКБ 18650 • Высокая мощность и точная настройка", price: 1000, inStock: true },
  { id: 16, name: "VOOPOO Drag 6", category: "pods", isTop: false, badge: "Новинка", specs: "Флагманская серия Drag • Платформа PnP X", price: 1000, inStock: true },
  { id: 17, name: "VOOPOO Drag E60", category: "pods", isTop: false, badge: "2550 мАч", specs: "Встроенный аккумулятор • Режим ECO и Smart", price: 1000, inStock: true },
  { id: 18, name: "VOOPOO Drag X3", category: "pods", isTop: false, badge: "PnP X", specs: "Сменный аккумулятор • Улучшенный верхний обдув", price: 1000, inStock: true },
  { id: 19, name: "VOOPOO Drag S3", category: "pods", isTop: false, badge: "PnP X", specs: "Встроенный аккумулятор • Компактный корпус", price: 1000, inStock: true },
  { id: 20, name: "Geekvape Aegis Hero 5", category: "pods", isTop: false, badge: "IP68", specs: "Защита от влаги и ударов • Верхний обдув", price: 1000, inStock: true },
  { id: 21, name: "Жидкость Злая Монашка", category: "liquids", isTop: false, badge: "Оригинал", specs: "Яркие насыщенные миксы • Разные варианты крепости", price: 1000, inStock: true },
  { id: 22, name: "Жидкость ГРЕХ Самоубийца", category: "liquids", isTop: false, badge: "Хит вкуса", specs: "Выразительная ароматика • Насыщенный вкус", price: 1000, inStock: true },
  { id: 23, name: "Жидкость Narkoz", category: "liquids", isTop: false, badge: "Оригинал", specs: "Сбалансированные сочетания • Чистая передача вкуса", price: 1000, inStock: true },
  { id: 24, name: "Жидкость Podonki", category: "liquids", isTop: false, badge: "Популярное", specs: "Линейка топовых вкусов • Оригинальный флакон", price: 1000, inStock: true },
  { id: 25, name: "Жидкость Dual", category: "liquids", isTop: false, badge: "Оригинал", specs: "Двойная насыщенность • Уточняйте вкусы в наличии", price: 1000, inStock: true },
  { id: 26, name: "Испарители VOOPOO PnP X", category: "coils", isTop: false, badge: "Оригинал", specs: "Увеличенный ресурс • Защита от протечек", price: 1000, inStock: true },
  { id: 27, name: "Испарители Smoant K5", category: "coils", isTop: true, badge: "Хит", specs: "Сетка Mesh • Для устройств серии Pasito / Knight", price: 1000, inStock: true },
  { id: 28, name: "Испарители Smoant S4", category: "coils", isTop: false, badge: "Оригинал", specs: "Чистая вкусопередача • Оригинальный блистер", price: 1000, inStock: true },
  { id: 29, name: "Испарители на GeekVape Aegis Hero 2", category: "coils", isTop: false, badge: "Оригинал", specs: "Сменные испарители для платформы Aegis Hero 2", price: 1000, inStock: true },
  { id: 30, name: "Картриджи Vaporesso XROS", category: "tanks", isTop: false, badge: "0.4–1.2 Ω", specs: "Верхняя заправка • Технология COREX", price: 1000, inStock: true },
  { id: 31, name: "Бак на Smoant Pasito Pro", category: "tanks", isTop: false, badge: "Оригинал", specs: "Сменный картридж-бак • Удобная боковая заправка", price: 1000, inStock: true },
  { id: 32, name: "Бак на Smoant Pasito 2", category: "tanks", isTop: false, badge: "6 мл", specs: "Увеличенный объём • Верхний регулируемый обдув", price: 1000, inStock: true },
  { id: 33, name: "Бак на GeekVape Aegis Hero 2", category: "tanks", isTop: false, badge: "Оригинал", specs: "Сменный бак с верхним обдувом и защитой от протечек", price: 1000, inStock: true },
  { id: 34, name: "Бак PnP-X на Drag", category: "tanks", isTop: false, badge: "PnP X", specs: "Оригинальный картридж-бак под испарители PnP X", price: 1000, inStock: true }
];

const CITIES = ["Москва", "Мытищи", "Химки", "Балашиха", "Подольск", "Королёв", "Одинцово", "Люберцы", "Красногорск", "Санкт-Петербург"];
const FIRST_NAMES = ["Алексей", "Дмитрий", "Максим", "Иван", "Артём", "Никита", "Даниил", "Егор", "Сергей", "Андрей", "Анна", "Мария", "Екатерина", "Дарья", "Алина"];

function createUserRecord({ id, name, phone, email, password, birthDate, city, tg, address, createdAt }) {
  const normPhone = String(phone || "").replace(/[^\d+]/g, "");
  const normEmail = String(email || "").trim().toLowerCase();
  return {
    id,
    name: name || `Пользователь #${id}`,
    phoneEnc: encryptField(normPhone),
    emailEnc: encryptField(normEmail),
    phoneHash: normPhone ? crypto.createHash("sha256").update(normPhone).digest("hex") : "",
    emailHash: normEmail ? crypto.createHash("sha256").update(normEmail).digest("hex") : "",
    passwordHash: password ? hashPassword(password) : "",
    birthDateEnc: encryptField(birthDate || "01.01.1998"),
    cityEnc: encryptField(city || "Москва"),
    tgEnc: encryptField(tg || ""),
    addressEnc: encryptField(address || ""),
    createdAt: createdAt || new Date().toISOString().slice(0, 10)
  };
}

function seedDb() {
  const users = [
    createUserRecord({
      id: 1,
      name: "Данила (Владелец)",
      phone: "+79160111205",
      email: "danisimov1205@mail.ru",
      password: process.env.GL_OWNER_PASSWORD || "OwnerPassword123!",
      birthDate: "12.05.1998",
      city: "Москва",
      tg: "@ghostline_owner",
      address: "Москва, центр",
      createdAt: "2026-01-01"
    })
  ];

  // Автосид 420 тестовых пользователей отключается через GL_SEED_DEMO=false
  const seedDemo = process.env.GL_SEED_DEMO !== "false";
  if (seedDemo) {
    for (let i = 2; i <= 420; i++) {
      const fn = FIRST_NAMES[i % FIRST_NAMES.length];
      const city = CITIES[i % CITIES.length];
      const day = String((i % 28) + 1).padStart(2, "0");
      const month = String((i % 12) + 1).padStart(2, "0");
      const year = 1988 + (i % 16);
      users.push(createUserRecord({
        id: i,
        name: `${fn} #${i}`,
        phone: `+7900${String(2000000 + i).slice(1)}`,
        email: `client${i}@ghostline-mail.ru`,
        password: "UserPass123!",
        birthDate: `${day}.${month}.${year}`,
        city,
        tg: `@client_${i}`,
        address: `${city}, удобная встреча`,
        createdAt: "2026-05-12"
      }));
    }
  }

  return {
    settings: {
      siteName: "GHOSTLINE",
      paymentInfo: "+79160111205 Данила",
      tgSupport: "https://t.me/GHOST_LINE911",
      tgChannel: "https://t.me/GHOSTLINE911",
      banner: ""
    },
    products: DEFAULT_PRODUCTS,
    users,
    carts: {},
    orders: [],
    tickets: {},
    sessions: {},
    otpChallenges: {}
  };
}

function loadDb() {
  if (!fs.existsSync(DB_FILE)) {
    const initial = seedDb();
    saveDb(initial);
    return initial;
  }
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function saveDb(db) {
  const dir = path.dirname(DB_FILE);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const tmp = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db), "utf8");
  fs.renameSync(tmp, DB_FILE);
}

function hydrateUser(rec) {
  if (!rec) return null;
  return {
    id: rec.id,
    name: rec.name,
    phone: decryptField(rec.phoneEnc),
    email: decryptField(rec.emailEnc),
    birthDate: decryptField(rec.birthDateEnc),
    city: decryptField(rec.cityEnc),
    tg: decryptField(rec.tgEnc),
    address: decryptField(rec.addressEnc),
    createdAt: rec.createdAt
  };
}

module.exports = { loadDb, saveDb, createUserRecord, hydrateUser, hashPassword, verifyPassword, encryptField };
