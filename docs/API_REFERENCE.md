# Nero Wire — REST API & Live Streaming Reference

Base URL (default loopback-only): `http://127.0.0.1:7878/api/v1`

OpenAPI 3.1.0 JSON schema is served live at `GET /api/v1/openapi.json` and archived in [schemas/openapi-v1.json](../schemas/openapi-v1.json).

## Authentication & Security

- By default, `nerowire server` binds exclusively to `127.0.0.1:7878`.
- Attempting to bind to a non-loopback address (`0.0.0.0`, LAN IP) without `--token` / `NEROWIRE_API_TOKEN` is rejected at startup.
- When `--token` is set, supply `Authorization: Bearer <token>` on all `/api/v1/*` requests (except `/api/v1/health` and `/api/v1/openapi.json`).
- Request bodies are capped at 16 MiB and protected by a sliding-window rate limiter.

## Live Streaming Channels

- **WebSocket**: `ws://127.0.0.1:7878/api/v1/labs/{id}/ws` — streams real-time `metrics_snapshot`, `packet_trace`, `link_updated`, `node_added`, `benchmark_complete`, and `chaos_complete` JSON events.
- **Server-Sent Events (SSE)**: `GET /api/v1/labs/{id}/events/stream` — streams lab lifecycle and mutation events over HTTP.

## Key Endpoint Groups

- **System**: `GET /health`, `GET /capabilities`, `GET /templates`, `POST /templates/{name}/launch`, `GET /plugins`
- **Labs**: `GET/POST /labs`, `GET/DELETE /labs/{id}`, `GET/PUT /labs/{id}/topology`, `POST /labs/{id}/validate`, `POST /labs/{id}/{start|stop|pause|resume|step|speed}`
- **Nodes & Links**: `GET/POST /labs/{id}/nodes`, `GET/PATCH/DELETE /labs/{id}/nodes/{node_id}`, `POST /labs/{id}/nodes/{node_id}/{exec|routes|firewall}`, `GET/POST /labs/{id}/links`, `PATCH/DELETE /labs/{id}/links/{link_id}`
- **Traffic & Capture**: `POST /labs/{id}/{trace|ping|http|dns}`, `POST /labs/{id}/capture/{start|stop}`, `GET /labs/{id}/packets`, `GET /labs/{id}/packets/stats`, `GET /labs/{id}/packets/export?format=pcap|pcapng|json|csv`
- **Analysis & Snapshots**: `POST /labs/{id}/benchmark`, `POST /labs/{id}/vpn/evaluate`, `POST /labs/{id}/chaos`, `POST /labs/{id}/diagnose`, `GET/POST /labs/{id}/snapshots`, `POST /labs/{id}/snapshots/{snap_id}/restore`, `GET /labs/{id}/snapshots/diff`, `GET /labs/{id}/report`
