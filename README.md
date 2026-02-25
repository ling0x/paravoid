# paravoid

A self-hosted one-time secret notes service built with **Axum** + **redb**.

Secrets are AES-256-GCM encrypted server-side. The decryption key is returned **once** at creation time and never stored — once a secret is revealed it is atomically deleted from the database.

## Flow

```
POST /api/secrets        → encrypt message → store ciphertext → return { id, key, link }
GET  /api/secrets/:id    → check existence / expiry (no plaintext)
POST /api/secrets/:id/reveal  → decrypt + atomically delete → return plaintext (one-time)
```

## Quickstart

```bash
cargo run
```

Server starts on `http://0.0.0.0:3000`.

## API

### Create a secret
```http
POST /api/secrets
Content-Type: application/json

{ "message": "my secret", "ttl_secs": 3600 }
```

**Response:**
```json
{
  "id": "<uuid>",
  "key": "<hex-aes-key>",
  "link": "/api/secrets/<uuid>/reveal",
  "expires_at": 1234567890
}
```

Share **both** the `id` and `key` with the recipient (e.g. embed both in a fragment URL so the key never hits your server logs).

### Check existence (no plaintext)
```http
GET /api/secrets/:id
```

### Reveal (one-time, then deleted)
```http
POST /api/secrets/:id/reveal
Content-Type: application/json

{ "key": "<hex-aes-key>" }
```

**Response:**
```json
{ "id": "<uuid>", "message": "my secret" }
```

After this call the secret is permanently gone.

## Storage

Uses [redb](https://github.com/cberner/redb) — a pure-Rust embedded key-value database. The database file is created at `paravoid.redb` on first run.

## Security Notes

- AES-256-GCM with a random nonce per secret
- The decryption key is **never** stored server-side — only the ciphertext + nonce live in redb
- Secrets are atomically deleted on first reveal — no race conditions
- TTL enforcement on both peek and reveal
- For true zero-knowledge, encrypt client-side before sending and only store the ciphertext
