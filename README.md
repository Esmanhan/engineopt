# engineopt — сайт Tessera

Сайт Tessera — AI-агентства: SEO и GEO продвижение, AI-видео генерация, собственные CRM и ИИ-боты для продаж.

- `index.html` — весь сайт: 3D-сцена из частиц на Three.js (r128, cdnjs), страницы через хэш:
  `#home`, `#audit`, `#pricing`, `#services`, `#seo-geo`, `#ai-video`, `#crm`, `#ai-bots`, `#cases`, `#faq`, `#contacts`.
- `api/audit.js` — серверная функция бесплатного аудита (Vercel).
- `api/_lib/audit-core.js` — логика аудита.

## Бесплатный аудит

Пользователь вводит сайт и email. Функция:

1. Читает главную, `robots.txt`, `sitemap.xml`, `llms.txt` и проверяет 23 пункта: индексация, title, description, H1, HTTPS, скорость, мобильная версия, доступ для Googlebot, YandexBot, GPTBot, OAI-SearchBot, Google-Extended, JSON-LD, FAQ, текст без JavaScript, телефон, город, цены.
2. Определяет нишу и город бизнеса и формирует запросы клиента.
3. Спрашивает ChatGPT (с веб-поиском) и Gemini (с Google Search) и проверяет, называют ли они бизнес.
4. Смотрит позиции в Google через Serper.
5. Отправляет заявку (сайт, email, оценка) в Telegram.

Шаги 2–5 включаются, только если заданы ключи. Без ключей работает техническая проверка.

## Деплой

Работает на Vercel (GitHub Pages не запускает серверные функции): импортировать репозиторий в Vercel, Framework Preset — Other.

Переменные окружения (Settings → Environment Variables):

| Переменная | Для чего |
| --- | --- |
| `OPENAI_API_KEY` | ответы ChatGPT и определение ниши |
| `OPENAI_MODEL` | модель для ответов, по умолчанию `gpt-4o-mini` |
| `OPENAI_SEARCH_TOOL` | инструмент веб-поиска, по умолчанию `web_search_preview` |
| `GEMINI_API_KEY` | ответы Gemini |
| `GEMINI_MODEL` | по умолчанию `gemini-2.5-flash` |
| `SERPER_API_KEY` | позиции в Google (serper.dev) |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | уведомления о новых аудитах |

## Что заполнить

- Контакты — объект `CONTACTS` в начале скрипта в `index.html`.
- Цены тарифов — блок `data-view="pricing"` и FAQ в `index.html`.
