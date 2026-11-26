# Sentinel data and alert architecture

## Responsibilities

- **PostgreSQL** is the durable source of truth for incidents and users.
- **Redis Pub/Sub** carries best-effort live alert notifications to the running backend listener.
- **Redis cache** temporarily stores `/incidents?limit=N` responses for 30 seconds.
- **Socket.IO** broadcasts newly persisted incidents to connected dashboard clients.
- **React** loads history from the API on startup, then listens for `new_alert` events.

## Alert flow

1. A detector calls `publish_alert()`.
2. `publish_alert()` inserts the incident into PostgreSQL and commits.
3. It invalidates cached incident-list keys (TTL is the fallback if Redis is unavailable).
4. It publishes the persisted incident, including its database ID, to `sentinel:alerts`.
5. `realtime.py` receives the Redis message and emits `new_alert` through Socket.IO.
6. React merges the event into its list by incident ID.

If PostgreSQL persistence fails, the alert is not published as a successful incident. If Redis fails after the commit, the incident remains in PostgreSQL and appears when the frontend refreshes/reloads history. Pub/Sub does not replay missed events.

## Cache behavior

`GET /incidents?limit=50` checks Redis first. On a cache miss (or Redis error), it queries PostgreSQL and attempts to cache the result for 30 seconds. New incidents invalidate matching list-cache keys. Cache failure never prevents PostgreSQL history from being returned.

## Run locally

1. Start infrastructure: `docker compose -f docker/docker-compose.yml up -d`
2. Copy `backend/.env.example` to `backend/.env`; adjust URLs for your runtime. When backend runs on the host, `localhost` URLs are appropriate. From another Compose service, use service hostnames such as `postgres` and `redis`.
3. Install backend requirements and run the app from `backend/` with `uvicorn app.main:app --reload`.
4. Install frontend dependencies and start Vite.

The database tables must be created by your existing migration/setup process before the first incident insert. Do not rely on Redis as permanent incident storage.

## Security / production notes

- Set a strong `SECRET_KEY`, use private networking and Redis ACLs/password/TLS as appropriate.
- Restrict `FRONTEND_ORIGINS` to the deployed frontend origin(s). CORS is not authentication; add/verify Socket.IO authentication and per-user authorization before exposing sensitive alerts.
- The compose credentials are development-only. Do not expose database/Redis ports publicly.
- For stronger event delivery guarantees, consider a PostgreSQL transactional outbox + worker or Redis Streams. Current Pub/Sub remains best-effort.
