# AVERON Server

Первый этап независимого backend AVERON: Fastify API, PostgreSQL, базовые маршруты регистрации/авторизации и авторизованный Socket.IO шлюз.

## Требования

- Node.js 22 или новее.
- PostgreSQL 15 или новее.
- npm.

## Локальный запуск

1. Создать базу и пользователя PostgreSQL.
2. Скопировать `.env.example` в `.env` и заполнить значения.
3. Установить зависимости: `npm install`.
4. Применить миграцию: `psql "$DATABASE_URL" -f migrations/001_initial.sql`.
5. Запустить сервер: `npm run dev`.

Проверки:
- `GET /health` — процесс API отвечает.
- `GET /health/ready` — API и PostgreSQL доступны.
- `POST /auth/register` — создание аккаунта (username, email, password; пароль минимум 12 символов).
- `POST /auth/login` — вход по email и паролю.
- `POST /auth/refresh` — ротация refresh-токена.
- `POST /auth/logout` — отзыв refresh-токена.
- `GET /api/me` — получить свой профиль (Bearer access-токен).
- `PATCH /api/me` — изменить имя, описание, аватар или статус.
- `GET /api/users/:userId` — получить публичную часть профиля пользователя.
- `GET /api/users/search?q=...` — поиск пользователей по началу имени.
- `GET /api/friends` — список друзей.
- `GET /api/friend-requests` — входящие заявки.
- `POST /api/friend-requests/:userId` — отправить заявку.
- `POST /api/friend-requests/:requestId/accept` — принять заявку.
- `POST /api/friend-requests/:requestId/reject` — отклонить заявку.
- `DELETE /api/friends/:userId` — удалить друга.
- `GET /api/messages/:userId` — история личного чата (только с другом).
- `POST /api/messages/:userId` — отправить личное сообщение (только другу).
- `POST /api/servers` — создать сообщество с начальными текстовым и голосовым каналами.
- `GET /api/servers` — список сообществ пользователя.
- `GET /api/servers/discover?q=...` — поиск публичных сообществ.
- `POST /api/servers/:serverId/join` и `DELETE /api/servers/:serverId/leave` — вступить/выйти.
- `GET /api/servers/:serverId/channels` — список каналов.
- `POST /api/servers/:serverId/channels` — создать канал (владелец/администратор).
- `PATCH` и `DELETE /api/servers/:serverId/channels/:channelId` — изменить/удалить канал.
- `GET` и `POST /api/servers/:serverId/channels/:channelId/messages` — история и отправка сообщений текстового канала.
- `GET /api/servers/:serverId/members` — список участников и ролей.
- `PATCH /api/servers/:serverId/members/:userId/role` — назначение роли.
- `POST /api/servers/:serverId/invites` и `POST /api/invites/:token/accept` — создание и принятие приглашения.
- `POST /api/servers/:serverId/members/:userId/kick` — исключение участника.
- `POST /api/servers/:serverId/members/:userId/ban` — бан с причиной и сроком или навсегда.
- `GET /api/servers/:serverId/bans` и `DELETE /api/servers/:serverId/bans/:userId` — список банов и разбан.

## Realtime

Socket.IO работает на том же HTTP-порту. Подключение требует access-токен: передавайте его в `auth.token` или в query-параметре `token` (второй вариант оставлен для совместимости с текущим клиентом). После успешной проверки сервер отправляет `averon:ready`. Поддерживаются `heartbeat`, `disconnectUser` и тестовое событие `averon:ping`. При первом подключении пользователя сервер отправляет `averon:presence` со статусом online, при отключении последнего соединения — offline. Пока присутствие рассылается всем подключённым авторизованным клиентам; позже ограничим его друзьями/контактами.

Это пока базовый авторизованный транспорт. События друзей, каналов, сообщений, присутствия и SFU из старого клиента ещё не реализованы и не должны считаться рабочими.

## Безопасность

- Не коммитьте `.env`, пароли, JWT-секреты и реальные токены.
- Для production используйте TLS reverse proxy, отдельные секреты и сетевые правила.
- База хранит только password hash, а не открытые пароли.
- Миграции применяются отдельно от запуска приложения.

## Статус

Это начальный каркас. Базовые маршруты регистрации, входа, ротации и отзыва refresh-сессии добавлены, но пока не прошли сборку и интеграционные тесты. Профили и базовые статусы присутствия добавлены; Socket.IO шлюз авторизует соединения и поддерживает heartbeat. Друзья, заявки и личные сообщения реализованы через REST API с сохранением в PostgreSQL. Realtime-доставка сообщений и голосовой SFU ещё не реализованы. Роли, приглашения и базовая модерация добавлены через REST API. Сообщества, каналы и текстовые сообщения доступны через REST API. Не выставляйте этот сервер в публичный интернет до завершения этих этапов, настройки TLS и проверки безопасности.
