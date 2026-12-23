# AZARAKHSH Frontend — API assumptions

Base `/api`, cookie auth (`credentials: include`). CSRF: token captured from
`csrf_token`/`csrfToken` in `/auth/me`, `/auth/login`, `/auth/setup` responses
(or a readable `csrf_token` cookie) and sent as `X-CSRF-Token` on mutations.
Any 401 outside `/auth/*` returns the UI to Login. Responses may be bare or
wrapped in `{data: …}`; lists may be arrays or `{items|users|…, total, page, per_page}`.
Field aliases (snake/camel, several synonyms) are normalised in `src/lib/api.ts`.

## Endpoints used
- `GET /auth/me` → `{admin:{username}, csrf_token, setup_needed?}`; 401 body may carry `setup_needed:true`
- `POST /auth/setup` `{username,password}` (first-run), `POST /auth/login`, `POST /auth/logout`
- `GET /dashboard` → `{users:{total,active,disabled,expired}, traffic:{used_bytes,limit_bytes,remaining_bytes},
  system:{cpu_percent,memory_used_bytes,memory_total_bytes,disk_used_bytes,disk_total_bytes},
  services|protocols:[{name,status}], traffic_daily:[{date,bytes|download_bytes+upload_bytes}],
  recent_events:[{type,message,created_at}], alerts:[string|{message}]}`
- `GET /users?search&status&page&per_page` → `{items,total}`; user:
  `{id,name|username,status|enabled,used_bytes,volume_bytes(0=unlimited),expires_at,created_at,note,protocols:[id|{id}]}`
- `POST /users` `{name,username,note,enabled,protocols[],volume_bytes,expires_at,duration_days?}`
- `PUT /users/:id` (same body), `DELETE /users/:id`
- `POST /users/:id/enable|disable|reset-usage`, `POST /users/:id/extend {days}`,
  `POST /users/:id/add-volume {volume_bytes}`
- `POST /users/bulk` `{ids, action: enable|disable|delete|reset_usage|extend|add_volume, days?, volume_bytes?}`
- `GET /users/:id` → user fields (or `{user}`) + `subscription:{url}`/`subscription_url`,
  `configs:[{protocol,config|link,status|enabled}]`, `activity:[{type,message,created_at}]`
- `GET /protocols` → `[{id,enabled,status,settings:{port,transport,security,path,host}}]`
  (6 known protocols always rendered; missing ones show disabled)
- `PUT /protocols/:id` `{enabled, settings:{…}, …settings}` (flattened copy included for tolerance)
- `GET /subscriptions` → `[{id,user_name|user_id,status|revoked,url?,updated_at}]`
- `POST /subscriptions/:id/rotate` → may return new `{url}` (shown once, kept in UI state)
- `POST /subscriptions/:id/revoke`
- `GET /server` → system fields above + `hostname,version,uptime_seconds,rx_bytes,tx_bytes,services:[{name,status,port}]`
- `GET /server/health` → `{status|ok, checks?:[{name,status|ok}]}`; `GET /server/logs?lines=N` → text, `{logs}`, or `[{time,level,message}]`
- `GET /backups` → `[{id,name,created_at,size_bytes,status,download_url?}]`
- `POST /backups`, `POST /backups/:id/restore`, download `GET /backups/:id/download` (cookie auth)
- `GET /settings` → `{server_host, panel_port, <protocol>_port…, telegram_chat_id, telegram_token_configured, language}`
  (token itself must NOT be returned); `PUT /settings` same fields, `telegram_bot_token` only when changed
- `GET /audit?page&per_page&search` → `[{id,created_at,type|action,actor,message|details}]`
  (falls back to `GET /events` on 404)

## Gaps / decisions for backend to confirm
1. Exact endpoint/field names above are assumptions (no backend spec existed yet) — align or tell frontend.
2. Subscription `url` in list: if tokens are hashed and never re-shown, list will show `—`
   and copy/QR appear only after rotate (by design).
3. User create: both `duration_days` and `expires_at` may be sent; backend should prefer one consistently.
4. No fake data anywhere: missing fields render `—`/empty states, not invented numbers.
