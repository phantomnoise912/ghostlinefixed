# GHOSTLINE v4.3 — Исправленный комплект для Vercel + GitHub

## Что исправлено в этой версии
1. **Запуск локально (`npm run dev`)**: в `api/index.js` добавлен встроенный HTTP-сервер (`http.createServer`), который включается только при прямом запуске (`node api/index.js`) и не мешает работе Vercel Serverless Functions.
2. **Безопасность OTP-кодов**: убрана безусловная утечка `devCodes` в продакшене. В продакшене Vercel коды возвращаются в браузер только если явно задана переменная `GL_DEV_OTP=true`.
3. **Защита от timing-атак**: сравнение OTP-кодов и `GL_ADMIN_CODE` переведено на `crypto.timingSafeEqual`.
4. **Скрыт код админки на фронтенде**: из `public/index.html` убрана подсказка `179635` в label/placeholder, поле сделано `type="password"`.
5. **Маршрутизация в `vercel.json`**: добавлено явное правило `"source": "/"` → `"/public/index.html"`.
6. **Гибкий автосид**: добавлены переменные `GL_OWNER_PASSWORD` и `GL_SEED_DEMO` (поставьте `GL_SEED_DEMO=false`, чтобы не создавать 419 тестовых клиентов).

## Как выложить на GitHub и Vercel (пошагово)
1. **GitHub**:
   - Создайте новый репозиторий (например, `ghostline-shop`).
   - Загрузите **содержимое** папки `ghostline_fixed` (файлы `vercel.json`, `package.json`, `README.md` и папки `api/`, `public/`) в корень репозитория.
2. **Vercel**:
   - Зайдите на [vercel.com](https://vercel.com) → **Add New → Project**.
   - Импортируйте репозиторий `ghostline-shop`.
   - Framework Preset оставьте **Other**, Root Directory — `./`.
3. **Переменные окружения (Settings → Environment Variables)**:
   - `GL_MASTER_KEY` — длинная случайная строка (32+ символа) для шифрования данных.
   - `GL_ADMIN_CODE` — ваш секретный код для входа в админ-панель.
   - `GL_OWNER_PASSWORD` — пароль владельца (по умолчанию `OwnerPassword123!`).
   - `GL_SEED_DEMO` — `true` (с демо-клиентами) или `false` (только владелец).
   - `GL_DEV_OTP` — `true` только на время теста без SMS/Email шлюзов, потом удалите или поставьте `false`.
   - Опционально для реальной доставки кодов: `RESEND_API_KEY`, `MAIL_FROM`, `SMS_RU_API_ID`.
4. Нажмите **Deploy**.

## Важное замечание про хранение данных на Vercel
Текущая версия использует `/tmp/ghostline_vercel_db.json`. На Vercel папка `/tmp` временная: при «холодном старте» функции новые заказы и регистрации могут сбрасываться. Для боевого магазина подключите постоянную БД (Upstash Redis / Vercel KV или Supabase).
