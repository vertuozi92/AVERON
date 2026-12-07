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
4. Применить все миграции `migrations/*.sql` по порядку (с учётом уже применённых). Для нового окружения сначала `001_initial.sql`, затем остальные миграции по возрастанию номера.
5. Запустить сервер: `npm run dev`.

Проверки:
- `GET /health` — процесс API отвечает.
- `GET /health/ready` — API и PostgreSQL доступны.
- `POST /auth/register` — создание аккаунта (username, email, password; пароль минимум 12 символов).
- `POST /auth/login` — вход по email и паролю.
- `POST /auth/refresh` — ротация refresh-токена.
- `POST /auth/logout` — отзыв refresh-токена.
- `GET /auth/email/status` — статус подтверждения адреса текущего аккаунта.
- `POST /auth/email/verification/send` — повторная отправка письма подтверждения.
- `GET /auth/email/verification/confirm?token=...` — подтверждение адреса по одноразовой ссылке.
- `POST /auth/email/change/request` — запрос смены адреса (текущий пароль и, если включена, TOTP 2FA).
- `GET /auth/email/change/confirm?token=...` — подтверждение нового адреса; после смены все активные сеансы отзываются.

Для отправки писем настройте `RESEND_API_KEY`, `EMAIL_FROM`, `PUBLIC_API_URL` и `PUBLIC_APP_URL` в `server/.env`. Токены подтверждения хранятся в БД только в виде SHA-256-хеша, действуют 30 минут и одноразовые. Смена адреса не применяется до подтверждения нового ящика.

Миграция `017_account_security_audit.sql` добавляет журнал событий безопасности и временную блокировку входа: после 8 неверных паролей для существующего аккаунта вход блокируется на 15 минут. Ответ при блокировке такой же, как при неверном пароле, чтобы не раскрывать состояние аккаунта. Новое устройство определяется по сочетанию IP-адреса и User-Agent; при первом входе с нового сочетания отправляется уведомление на почту, если Resend настроен. `GET /auth/security/events?limit=30` возвращает последние события текущего аккаунта. События включают успешные/неудачные входы, блокировки, смену пароля, сброс пароля, подтверждение и смену почты.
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

Это начальный каркас. Базовые маршруты регистрации, входа, ротации и отзыва refresh-сессии добавлены, но пока не прошли сборку и интеграционные тесты. Профили и базовые статусы присутствия добавлены; Socket.IO шлюз авторизует соединения и поддерживает heartbeat. Друзья, заявки и личные сообщения реализованы через REST API с сохранением в PostgreSQL. Socket.IO теперь поддерживает вступление в текстовую комнату, отправку сообщений каналов, личные сообщения, отметки прочтения и presence-события для друзей. Голосовой SFU ещё не реализован. Роли, приглашения и базовая модерация добавлены через REST API. Сообщества, каналы и текстовые сообщения доступны через REST API. Не выставляйте этот сервер в публичный интернет до завершения этих этапов, настройки TLS и проверки безопасности.


### Realtime события Socket.IO

Подключение: передать access JWT в `auth: { token }`, транспорт WebSocket.

- `averon:ready` — подтверждение подключения.
- `averon:presence` — изменение онлайн-статуса друга.
- `averon:channel:join` с `{ serverId, channelId }` — войти в текстовую комнату после проверки членства.
- `averon:channel:leave` с `{ serverId, channelId }` — выйти из комнаты.
- `averon:message:send` с `{ serverId, channelId, content }` — сохранить и разослать сообщение участникам комнаты.
- `averon:message:new` — новое сообщение текстового канала.
- `averon:dm:send` с `{ recipientId, content }` — отправить личное сообщение другу.
- `averon:dm:new` — новое личное сообщение отправителю и получателю.
- `averon:dm:read` с `{ senderId }` — отметить входящие сообщения собеседника прочитанными.
- `averon:dm:read` — событие отправителю с ID прочитанных сообщений.

Отправляющие события поддерживают Socket.IO acknowledgement: `{ ok: true, message }` или `{ ok: false, error }`. Сервер повторно проверяет членство и дружбу, поэтому подписка на комнату не является заменой авторизации.


### История и управление сообщениями

Миграция `006_message_lifecycle.sql` добавляет метаданные редактирования и мягкого удаления.

- `GET /api/messages/:userId?limit=50&before=<ISO-8601>` — история личного чата, страница назад по времени.
- `PATCH /api/messages/:messageId` — изменить своё личное сообщение.
- `DELETE /api/messages/:messageId` — мягко удалить своё личное сообщение.
- `GET /api/servers/:serverId/channels/:channelId/messages?limit=50&before=<ISO-8601>` — история текстового канала с пагинацией.
- `PATCH /api/servers/:serverId/channels/:channelId/messages/:messageId` — изменить своё сообщение канала.
- `DELETE /api/servers/:serverId/channels/:channelId/messages/:messageId` — мягко удалить своё сообщение канала.
- Socket.IO: `averon:message:edit`, `averon:message:delete`; события результата — `averon:message:updated`, `averon:message:deleted`.

Удаление мягкое: запись остаётся в БД для целостности истории, но текст очищается. API пока не рассылает изменения, сделанные через REST, по Socket.IO; для мгновенного обновления интерфейса используйте соответствующие socket-события.


## Подключение нового клиентского адаптера

В клиенте добавлен отдельный модуль `src/services/averon.ts`. Он не заменяет старый RiceCall API автоматически: это изолированный слой для поэтапного переноса интерфейса.

В корневом `.env` укажите:
- `AVERON_API_URL=http://localhost:4500`
- `AVERON_WS_URL=http://localhost:4500`

Модуль предоставляет регистрацию, вход, обновление токена, профиль, поиск пользователей, друзей, сообщества, каналы, историю, личные сообщения и подключение к Socket.IO. После успешного входа передайте access token через `averon.setAccessToken(accessToken)`, затем вызовите `averon.connect()`.

Старые `MAIN_SERVICE_URL` и `MAIN_SERVICE_WS_URL` пока оставлены для совместимости с исходным клиентом RiceCall. Для реального перехода UI на AVERON потребуется отдельная миграция экранов и обработчиков событий.
