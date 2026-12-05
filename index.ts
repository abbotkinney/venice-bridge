export interface Env {
  DB: D1Database;
  FTW_OWNER_TOKEN: string;
  MEDIA: R2Bucket;
}

type EnrollmentRequest = {
  protocol_version: number;
  device_id: string;
  public_key: string;
  public_key_fingerprint: string;
  signature_algorithm: string;
  proof: string;
};

type MetadataRequest = {
  event_id: string;
  device_id: string;
  created_at: number;
  kind: string;
  duration_ms: number;
  expires_at: number;
  signature: string;
  signature_algorithm: string;
};

const TOKEN_TTL_MS = 15 * 60 * 1000;

function json(data: unknown, status = 200): Response {
  return Response.json(data, { status, headers: { "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Authorization, Content-Type, X-FTW-Protocol, X-FTW-Media-Protocol, X-FTW-Server-Retention-Days, X-FTW-Owner-Token", "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS" } });
}
function error(message: string, status: number): Response { return json({ error: message }, status); }
function bytesFromBase64(value: string): Uint8Array {
  try {
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch { throw new Error("invalid_base64"); }
}
function base64FromBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function ownedBuffer(bytes: Uint8Array): ArrayBuffer { return bytes.slice().buffer as ArrayBuffer; }
function hexColon(bytes: Uint8Array): string { return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(":"); }
function constantTimeEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let mismatch = 0;
  for (let i = 0; i < left.length; i++) mismatch |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return mismatch === 0;
}
function derEcdsaToRaw(der: Uint8Array): Uint8Array {
  if (der[0] !== 0x30) throw new Error("invalid_ecdsa_der");
  let offset = 1;
  const sequenceLength = der[offset++] < 0x80 ? der[offset - 1] : der[offset++] & 0x7f;
  if (sequenceLength > der.length - offset) throw new Error("invalid_ecdsa_der_length");
  if (der[offset++] !== 0x02) throw new Error("invalid_ecdsa_r");
  const rLength = der[offset++]; const r = der.slice(offset, offset + rLength); offset += rLength;
  if (der[offset++] !== 0x02) throw new Error("invalid_ecdsa_s");
  const sLength = der[offset++]; const s = der.slice(offset, offset + sLength);
  const normalize = (value: Uint8Array) => {
    let first = 0; while (first < value.length - 32 && value[first] === 0) first++;
    const trimmed = value.slice(first);
    if (trimmed.length > 32) throw new Error("ecdsa_integer_too_large");
    const normalized = new Uint8Array(32); normalized.set(trimmed, 32 - trimmed.length); return normalized;
  };
  const raw = new Uint8Array(64); raw.set(normalize(r), 0); raw.set(normalize(s), 32); return raw;
}
async function importPublicKey(publicKey: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("spki", ownedBuffer(bytesFromBase64(publicKey)), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
}
async function verifySignature(publicKey: CryptoKey, signature: string, canonical: string): Promise<boolean> {
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, ownedBuffer(derEcdsaToRaw(bytesFromBase64(signature))), ownedBuffer(new TextEncoder().encode(canonical)));
}
async function tokenHash(token: string): Promise<string> {
  return hexColon(new Uint8Array(await crypto.subtle.digest("SHA-256", ownedBuffer(new TextEncoder().encode(token))))).replaceAll(":", "");
}
function newToken(): string {
  const bytes = new Uint8Array(32); crypto.getRandomValues(bytes); return base64FromBytes(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
function isEnrollment(value: unknown): value is EnrollmentRequest {
  const v = value as EnrollmentRequest;
  return !!v && v.protocol_version === 1 && typeof v.device_id === "string" && v.device_id.length <= 128 && typeof v.public_key === "string" && typeof v.public_key_fingerprint === "string" && v.signature_algorithm === "SHA256withECDSA" && typeof v.proof === "string";
}
function isMetadata(value: unknown): value is MetadataRequest {
  const v = value as MetadataRequest;
  return !!v && typeof v.event_id === "string" && v.event_id.length <= 200 && typeof v.device_id === "string" && Number.isInteger(v.created_at) && typeof v.kind === "string" && v.kind.length <= 64 && Number.isInteger(v.duration_ms) && v.duration_ms >= 0 && Number.isInteger(v.expires_at) && typeof v.signature === "string" && v.signature_algorithm === "SHA256withECDSA";
}
async function body(request: Request): Promise<unknown> { try { return await request.json(); } catch { throw new Error("invalid_json"); } }
async function ownerAuthorized(request: Request, env: Env): Promise<boolean> { const supplied = request.headers.get("X-FTW-Owner-Token") ?? ""; return !!env.FTW_OWNER_TOKEN && constantTimeEqual(supplied, env.FTW_OWNER_TOKEN); }

async function issueToken(env: Env, deviceId: string, state = "ACTIVE"): Promise<Response> {
  const timestamp = Date.now();
  const token = newToken();
  const expiresAt = timestamp + TOKEN_TTL_MS;
  const hash = await tokenHash(token);
  await env.DB.batch([
    env.DB.prepare("UPDATE devices SET state=?, activated_at=COALESCE(activated_at, ?) WHERE device_id=?").bind(state, timestamp, deviceId),
    env.DB.prepare("DELETE FROM tokens WHERE device_id=?").bind(deviceId),
    env.DB.prepare("INSERT INTO tokens(token_hash, device_id, expires_at, revoked) VALUES (?, ?, ?, 0)").bind(hash, deviceId, expiresAt),
  ]);
  return json({ device_id: deviceId, state, access_token: token, token_type: "Bearer", expires_in: TOKEN_TTL_MS / 1000, expires_at: expiresAt });
}

async function enroll(request: Request, env: Env): Promise<Response> {
  const value = await body(request); if (!isEnrollment(value)) return error("invalid_enrollment_request", 400);
  let raw: Uint8Array; let key: CryptoKey;
  try {
    raw = bytesFromBase64(value.public_key); key = await importPublicKey(value.public_key);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", ownedBuffer(raw)));
    if (!constantTimeEqual(hexColon(digest), value.public_key_fingerprint)) return error("public_key_fingerprint_mismatch", 400);
    const canonical = `v=${value.protocol_version}\ndevice_id=${value.device_id}\npublic_key=${value.public_key}`;
    if (!await verifySignature(key, value.proof, canonical)) return error("invalid_enrollment_proof", 400);
  } catch { return error("invalid_public_key_or_proof", 400); }
  const existing = await env.DB.prepare("SELECT public_key_b64, state FROM devices WHERE device_id = ?").bind(value.device_id).first<{ public_key_b64: string; state: string }>();
  if (existing && (existing.public_key_b64 !== value.public_key || existing.state === "REVOKED")) return error("device_identity_conflict", 409);
  await env.DB.prepare("INSERT INTO devices(device_id, public_key_b64, fingerprint, state, created_at) VALUES (?, ?, ?, 'PENDING', ?) ON CONFLICT(device_id) DO UPDATE SET fingerprint=excluded.fingerprint").bind(value.device_id, value.public_key, value.public_key_fingerprint, Date.now()).run();
  return json({ device_id: value.device_id, state: "PENDING", message: "awaiting owner activation" });
}

async function activate(request: Request, env: Env, deviceId: string): Promise<Response> {
  if (!await ownerAuthorized(request, env)) return error("owner_authorization_required", 403);
  const existing = await env.DB.prepare("SELECT state FROM devices WHERE device_id = ?").bind(deviceId).first<{ state: string }>();
  if (!existing) return error("device_not_found", 404); if (existing.state === "REVOKED") return error("device_revoked", 409);
  const value = await body(request).catch(() => ({})) as { owner_label?: string };
  await env.DB.prepare("UPDATE devices SET owner_label=?, state='ACTIVE', activated_at=COALESCE(activated_at, ?) WHERE device_id=?").bind(value.owner_label ?? "owner", Date.now(), deviceId).run();
  return issueToken(env, deviceId);
}

async function rotateToken(request: Request, env: Env, deviceId: string, allowRevoked = false): Promise<Response> {
  if (!await ownerAuthorized(request, env)) return error("owner_authorization_required", 403);
  const existing = await env.DB.prepare("SELECT state FROM devices WHERE device_id = ?").bind(deviceId).first<{ state: string }>();
  if (!existing) return error("device_not_found", 404);
  if (existing.state === "REVOKED" && !allowRevoked) return error("device_revoked", 409);
  if (existing.state !== "ACTIVE" && !allowRevoked) return error("device_not_active", 409);
  return issueToken(env, deviceId);
}

async function revoke(request: Request, env: Env, deviceId: string): Promise<Response> {
  if (!await ownerAuthorized(request, env)) return error("owner_authorization_required", 403);
  const result = await env.DB.prepare("UPDATE devices SET state='REVOKED' WHERE device_id=?").bind(deviceId).run();
  if (!result.meta.changes) return error("device_not_found", 404);
  await env.DB.prepare("UPDATE tokens SET revoked=1 WHERE device_id=?").bind(deviceId).run();
  return json({ device_id: deviceId, state: "REVOKED", revoked_at: Date.now() });
}

async function deviceStatus(request: Request, env: Env, deviceId: string): Promise<Response> {
  if (!await ownerAuthorized(request, env) && (await authenticate(request, env, deviceId)) instanceof Response) return error("owner_authorization_required", 403);
  const row = await env.DB.prepare("SELECT d.device_id, d.state, d.owner_label, d.created_at, d.activated_at, t.expires_at, (SELECT COUNT(*) FROM metadata_events m WHERE m.device_id=d.device_id) AS metadata_count, (SELECT MAX(received_at) FROM metadata_events m WHERE m.device_id=d.device_id) AS last_metadata_at FROM devices d LEFT JOIN tokens t ON t.device_id=d.device_id WHERE d.device_id=? ORDER BY t.expires_at DESC LIMIT 1").bind(deviceId).first();
  return row ? json(row) : error("device_not_found", 404);
}

async function eventView(env: Env, deviceId: string, eventId: string): Promise<Record<string, unknown> | null> {
  const row = await env.DB.prepare("SELECT event_id, device_id, payload_json, received_at FROM metadata_events WHERE event_id=? AND device_id=?").bind(eventId, deviceId).first<{ event_id: string; device_id: string; payload_json: string; received_at: number }>();
  if (!row) return null;
  let payload: Record<string, unknown> = {};
  try { payload = JSON.parse(row.payload_json) as Record<string, unknown>; } catch { payload = {}; }
  const media = await env.DB.prepare("SELECT media_kind, size_bytes, uploaded_at, retain_until FROM media_objects WHERE event_id=? AND device_id=? ORDER BY media_kind").bind(eventId, deviceId).all();
  return { ...payload, event_id: row.event_id, device_id: row.device_id, received_at: row.received_at, acknowledged_at: row.received_at, media: media.results };
}

async function listEvents(request: Request, env: Env, deviceId: string): Promise<Response> {
  const authenticated = await authenticate(request, env, deviceId); if (authenticated instanceof Response) return authenticated;
  const url = new URL(request.url);
  const limit = Math.min(50, Math.max(1, Number.parseInt(url.searchParams.get("limit") ?? "20", 10) || 20));
  const offset = Math.max(0, Number.parseInt(url.searchParams.get("offset") ?? "0", 10) || 0);
  const rows = await env.DB.prepare("SELECT event_id FROM metadata_events WHERE device_id=? ORDER BY received_at DESC LIMIT ? OFFSET ?").bind(deviceId, limit + 1, offset).all<{ event_id: string }>();
  const hasMore = rows.results.length > limit;
  const events = [];
  for (const row of rows.results.slice(0, limit)) {
    const event = await eventView(env, deviceId, row.event_id); if (event) events.push(event);
  }
  return json({ events, limit, offset, has_more: hasMore });
}

async function getEvent(request: Request, env: Env, deviceId: string, eventId: string): Promise<Response> {
  const authenticated = await authenticate(request, env, deviceId); if (authenticated instanceof Response) return authenticated;
  const event = await eventView(env, deviceId, eventId);
  return event ? json(event) : error("event_not_found", 404);
}

async function authenticate(request: Request, env: Env, deviceId: string): Promise<{ public_key_b64: string } | Response> {
  const authorization = request.headers.get("Authorization") ?? "";
  if (!authorization.startsWith("Bearer ")) return error("bearer_token_required", 401);
  const hash = await tokenHash(authorization.slice(7).trim());
  const row = await env.DB.prepare("SELECT d.public_key_b64, d.state, t.expires_at, t.revoked FROM tokens t JOIN devices d ON d.device_id=t.device_id WHERE t.token_hash=? AND t.device_id=?").bind(hash, deviceId).first<{ public_key_b64: string; state: string; expires_at: number; revoked: number }>();
  if (!row || row.state !== "ACTIVE" || row.revoked || row.expires_at <= Date.now()) return error("invalid_or_expired_token", 401);
  return row;
}

async function metadata(request: Request, env: Env): Promise<Response> {
  if (request.headers.get("X-FTW-Protocol") !== "metadata-v1") return error("unsupported_protocol", 400);
  const value = await body(request); if (!isMetadata(value)) return error("invalid_metadata_request", 400);
  const authenticated = await authenticate(request, env, value.device_id); if (authenticated instanceof Response) return authenticated;
  if (value.expires_at <= Date.now()) return error("event_expired", 400);
  try {
    const key = await importPublicKey(authenticated.public_key_b64);
    const canonical = `event_id=${value.event_id}\ndevice_id=${value.device_id}\ncreated_at=${value.created_at}\nkind=${value.kind}\nduration_ms=${value.duration_ms}\nexpires_at=${value.expires_at}`;
    if (!await verifySignature(key, value.signature, canonical)) return error("invalid_metadata_signature", 400);
  } catch { return error("invalid_metadata_signature", 400); }
  const acknowledgedAt = Date.now();
  const existing = await env.DB.prepare("SELECT device_id, received_at FROM metadata_events WHERE event_id=?").bind(value.event_id).first<{ device_id: string; received_at: number }>();
  if (existing) return existing.device_id === value.device_id ? json({ accepted: true, duplicate: true, event_id: value.event_id, acknowledged_at: existing.received_at }) : error("event_id_conflict", 409);
  await env.DB.prepare("INSERT INTO metadata_events(event_id, device_id, payload_json, received_at) VALUES (?, ?, ?, ?)").bind(value.event_id, value.device_id, JSON.stringify(value), acknowledgedAt).run();
  return json({ accepted: true, duplicate: false, event_id: value.event_id, acknowledged_at: acknowledgedAt });
}

function mediaKind(value: string): "video" | "thumbnail" | null {
  return value === "video" || value === "thumbnail" ? value : null;
}

async function mediaUpload(request: Request, env: Env, deviceId: string, eventId: string, kindValue: string): Promise<Response> {
  if (request.headers.get("X-FTW-Media-Protocol") !== "media-v1") return error("unsupported_media_protocol", 400);
  const kind = mediaKind(kindValue); if (!kind) return error("invalid_media_kind", 400);
  const authenticated = await authenticate(request, env, deviceId); if (authenticated instanceof Response) return authenticated;
  const event = await env.DB.prepare("SELECT event_id FROM metadata_events WHERE event_id=? AND device_id=?").bind(eventId, deviceId).first();
  if (!event) return error("metadata_event_required", 409);
  const length = Number(request.headers.get("Content-Length") ?? "0");
  if (!request.body || !Number.isFinite(length) || length <= 0 || length > 512 * 1024 * 1024) return error("invalid_media_body", 400);
  const retentionDays = Math.min(30, Math.max(1, Number.parseInt(request.headers.get("X-FTW-Server-Retention-Days") ?? "7", 10) || 7));
  const uploadedAt = Date.now();
  const objectKey = `devices/${deviceId}/events/${eventId}/${kind}.ftwclip`;
  await env.MEDIA.put(objectKey, request.body, {
    httpMetadata: { contentType: "application/octet-stream", cacheControl: "private, no-store" },
    customMetadata: { device_id: deviceId, event_id: eventId, media_kind: kind, retain_until: String(uploadedAt + retentionDays * 24 * 60 * 60 * 1000) },
  });
  await env.DB.prepare("INSERT INTO media_objects(event_id, device_id, media_kind, object_key, size_bytes, uploaded_at, retain_until) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id, media_kind) DO UPDATE SET object_key=excluded.object_key, size_bytes=excluded.size_bytes, uploaded_at=excluded.uploaded_at, retain_until=excluded.retain_until").bind(eventId, deviceId, kind, objectKey, length, uploadedAt, uploadedAt + retentionDays * 24 * 60 * 60 * 1000).run();
  return json({ accepted: true, event_id: eventId, media_kind: kind, object_key: objectKey, uploaded_at: uploadedAt, retain_until: uploadedAt + retentionDays * 24 * 60 * 60 * 1000 });
}

async function mediaDownload(request: Request, env: Env, deviceId: string, eventId: string, kindValue: string): Promise<Response> {
  const kind = mediaKind(kindValue); if (!kind) return error("invalid_media_kind", 400);
  const authenticated = await authenticate(request, env, deviceId); if (authenticated instanceof Response) return authenticated;
  const row = await env.DB.prepare("SELECT object_key, retain_until FROM media_objects WHERE event_id=? AND device_id=? AND media_kind=?").bind(eventId, deviceId, kind).first<{ object_key: string; retain_until: number }>();
  if (!row) return error("media_not_found", 404);
  if (row.retain_until <= Date.now()) return error("media_expired", 410);
  const object = await env.MEDIA.get(row.object_key, { range: request.headers });
  if (!object) return error("media_not_found", 404);
  const headers = new Headers(); object.writeHttpMetadata(headers); headers.set("Cache-Control", "private, no-store"); headers.set("ETag", object.httpEtag); headers.set("Access-Control-Allow-Origin", "*"); headers.set("Access-Control-Expose-Headers", "Content-Length, Content-Type, ETag");
  return new Response(object.body, { status: 200, headers });
}

async function pruneMedia(env: Env): Promise<number> {
  const rows = await env.DB.prepare("SELECT event_id, media_kind, object_key FROM media_objects WHERE retain_until <= ? LIMIT 100").bind(Date.now()).all<{ event_id: string; media_kind: string; object_key: string }>();
  if (!rows.results.length) return 0;
  await Promise.all(rows.results.map((row) => env.MEDIA.delete(row.object_key)));
  for (const row of rows.results) await env.DB.prepare("DELETE FROM media_objects WHERE event_id=? AND media_kind=?").bind(row.event_id, row.media_kind).run();
  return rows.results.length;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Authorization, Content-Type, X-FTW-Protocol, X-FTW-Media-Protocol, X-FTW-Server-Retention-Days, X-FTW-Owner-Token", "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS", "Access-Control-Max-Age": "600" } });
      if (request.method === "GET" && url.pathname === "/healthz") return json({ ok: true, service: "ftw-ring-enrollment-cloudflare" });
      if (request.method === "POST" && url.pathname === "/v1/enrollment/requests") return enroll(request, env);
      const activation = url.pathname.match(/^\/v1\/enrollment\/([^/]+)\/activate$/); if (request.method === "POST" && activation) return activate(request, env, decodeURIComponent(activation[1]));
      const rotate = url.pathname.match(/^\/v1\/devices\/([^/]+)\/token\/rotate$/); if (request.method === "POST" && rotate) return rotateToken(request, env, decodeURIComponent(rotate[1]));
      const reactivate = url.pathname.match(/^\/v1\/devices\/([^/]+)\/reactivate$/); if (request.method === "POST" && reactivate) return rotateToken(request, env, decodeURIComponent(reactivate[1]), true);
      const revokeMatch = url.pathname.match(/^\/v1\/devices\/([^/]+)\/revoke$/); if (request.method === "POST" && revokeMatch) return revoke(request, env, decodeURIComponent(revokeMatch[1]));
      const statusMatch = url.pathname.match(/^\/v1\/devices\/([^/]+)\/status$/); if (request.method === "GET" && statusMatch) return deviceStatus(request, env, decodeURIComponent(statusMatch[1]));
      const eventDetailMatch = url.pathname.match(/^\/v1\/devices\/([^/]+)\/events\/([^/]+)$/); if (request.method === "GET" && eventDetailMatch) return getEvent(request, env, decodeURIComponent(eventDetailMatch[1]), decodeURIComponent(eventDetailMatch[2]));
      const eventListMatch = url.pathname.match(/^\/v1\/devices\/([^/]+)\/events$/); if (request.method === "GET" && eventListMatch) return listEvents(request, env, decodeURIComponent(eventListMatch[1]));
      const mediaMatch = url.pathname.match(/^\/v1\/devices\/([^/]+)\/events\/([^/]+)\/media\/(video|thumbnail)$/);
      if (mediaMatch && request.method === "PUT") return mediaUpload(request, env, decodeURIComponent(mediaMatch[1]), decodeURIComponent(mediaMatch[2]), mediaMatch[3]);
      if (mediaMatch && request.method === "GET") return mediaDownload(request, env, decodeURIComponent(mediaMatch[1]), decodeURIComponent(mediaMatch[2]), mediaMatch[3]);
      if (request.method === "POST" && url.pathname === "/v1/media/prune") { if (!await ownerAuthorized(request, env)) return error("owner_authorization_required", 403); return json({ deleted: await pruneMedia(env) }); }
      if (request.method === "POST" && url.pathname === "/v1/events/metadata") return metadata(request, env);
      return error("not_found", 404);
    } catch (exception) { console.error(exception); return error("internal_error", 500); }
  },
  async scheduled(_event: ScheduledEvent, env: Env): Promise<void> { await pruneMedia(env); },
};
