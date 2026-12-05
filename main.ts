import "./styles.css";
import { ApiError, DeviceStatus, EventPage, FtwApi, MediaObject, ViewerEvent, normalizeEndpoint } from "./api";

const SESSION_KEYS = { endpoint: "ftw.viewer.endpoint", deviceId: "ftw.viewer.device_id", token: "ftw.viewer.token" } as const;
const PAGE_SIZE = 20;
const app = document.querySelector<HTMLDivElement>("#app")!;

const state: { api: FtwApi | null; endpoint: string; deviceId: string; token: string; status: DeviceStatus | null; page: EventPage | null; selected: ViewerEvent | null; offset: number; loading: boolean } = {
  api: null, endpoint: sessionStorage.getItem(SESSION_KEYS.endpoint) || "", deviceId: sessionStorage.getItem(SESSION_KEYS.deviceId) || "", token: sessionStorage.getItem(SESSION_KEYS.token) || "", status: null, page: null, selected: null, offset: 0, loading: false,
};

function esc(value: unknown): string {
  return String(value ?? "").replace(/[&<>'"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[character] || character));
}
function date(value: number | null | undefined): string {
  if (!value) return "Not reported";
  const parsed = new Date(value);
  return Number.isNaN(parsed.valueOf()) ? "Not reported" : parsed.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}
function duration(value: number): string {
  const seconds = Math.max(0, Math.round(value / 1000));
  return `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}
function bytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}
function isExpired(value: number | null | undefined): boolean { return Boolean(value && value <= Date.now()); }
function media(kind: MediaObject[] | undefined, wanted: MediaObject["media_kind"]): MediaObject | undefined { return kind?.find((item) => item.media_kind === wanted); }
function api(): FtwApi { if (!state.api) throw new Error("Viewer is not connected"); return state.api; }
function sessionSave(): void {
  sessionStorage.setItem(SESSION_KEYS.endpoint, state.endpoint); sessionStorage.setItem(SESSION_KEYS.deviceId, state.deviceId); sessionStorage.setItem(SESSION_KEYS.token, state.token);
}
function sessionClear(): void { Object.values(SESSION_KEYS).forEach((key) => sessionStorage.removeItem(key)); state.endpoint = ""; state.deviceId = ""; state.token = ""; state.api = null; }
function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 401 || error.status === 403) return "Authentication failed or the token has expired. Paste a fresh short-lived token.";
    if (error.status === 404) return "This device or event is not available from the current Worker.";
    if (error.status === 410 || error.code === "media_expired") return "This media has expired on the server.";
    return error.message;
  }
  return error instanceof Error ? error.message : "Network request failed. Check the endpoint and connection.";
}

function renderConnection(message = ""): void {
  app.innerHTML = `
    <main class="connect-page">
      <section class="brand-block"><div class="brand-mark">FTW</div><div><p class="eyebrow">RING / OWNER VIEWER</p><h1>See what your camera knows.</h1></div></section>
      <p class="lede">A private, mobile-first window into synchronized event metadata and encrypted media. This viewer keeps your short-lived token in this browser session only.</p>
      <form id="connect-form" class="panel form-panel">
        <label>Worker endpoint<input id="endpoint" name="endpoint" type="url" inputmode="url" placeholder="https://your-worker.workers.dev" value="${esc(state.endpoint)}" required /></label>
        <label>Device ID<input id="device-id" name="deviceId" type="text" autocapitalize="none" autocomplete="off" placeholder="device identifier from enrollment" value="${esc(state.deviceId)}" required /></label>
        <label>Short-lived bearer token<input id="token" name="token" type="password" autocapitalize="none" autocomplete="off" placeholder="paste the current access_token" value="${esc(state.token)}" required /></label>
        <button class="primary" type="submit">Connect securely <span aria-hidden="true">→</span></button>
        ${message ? `<p class="form-error" role="alert">${esc(message)}</p>` : ""}
      </form>
      <div class="trust-note"><span class="status-dot"></span><span>No media is stored by this viewer. Downloads stay in memory until you save them.</span></div>
    </main>`;
  document.querySelector<HTMLFormElement>("#connect-form")!.addEventListener("submit", (event) => { event.preventDefault(); connect(new FormData(event.currentTarget as HTMLFormElement)); });
}

function renderShell(message = ""): void {
  app.innerHTML = `
    <div class="app-shell">
      <header class="topbar"><div class="brand-lockup"><div class="brand-mark small">FTW</div><div><span class="eyebrow">RING / OWNER VIEWER</span><strong>FTW Ring</strong></div></div><div class="top-actions"><span class="online-pill"><span class="status-dot"></span>Session active</span><button id="sign-out" class="quiet-button">Sign out</button></div></header>
      <main class="dashboard">
        <section class="hero"><div><p class="eyebrow">PRIVATE CAMERA CONSOLE</p><h1>One calm place to review.</h1><p class="hero-copy">Metadata first. Media only when you ask for it.</p></div><div class="hero-device">${esc(state.deviceId.slice(0, 12))}<span>device</span></div></section>
        ${message ? `<div class="alert" role="alert">${esc(message)}</div>` : ""}
        <section id="status-panel" class="status-grid" aria-live="polite"><div class="panel loading-card">Loading device status…</div></section>
        <section class="events-section"><div class="section-heading"><div><p class="eyebrow">EVENT OUTBOX</p><h2>Recent activity</h2></div><button id="refresh" class="quiet-button">Refresh</button></div><div id="events-list" class="event-list"><div class="panel loading-card">Loading synchronized events…</div></div><div id="pagination" class="pagination"></div></section>
        <section id="detail" class="detail-slot"></section>
      </main>
      <footer class="footer">FTW Ring keeps the camera offline-first. This viewer uses the current Worker authentication and retention rules.</footer>
    </div>`;
  document.querySelector<HTMLButtonElement>("#sign-out")!.addEventListener("click", () => { sessionClear(); renderConnection(); });
  document.querySelector<HTMLButtonElement>("#refresh")!.addEventListener("click", () => refresh());
  refresh();
}

function renderStatus(status: DeviceStatus): void {
  const expiryLabel = status.expires_at ? (isExpired(status.expires_at) ? "Expired" : `Expires ${date(status.expires_at)}`) : "Token expiry unavailable";
  const stateLabel = status.state === "ACTIVE" ? "Active" : status.state;
  document.querySelector<HTMLDivElement>("#status-panel")!.innerHTML = `
    <article class="panel stat-card accent"><span class="eyebrow">DEVICE STATE</span><strong>${esc(stateLabel)}</strong><span class="muted">${esc(status.owner_label || "Owner device")}</span></article>
    <article class="panel stat-card"><span class="eyebrow">TOKEN</span><strong>${esc(expiryLabel)}</strong><span class="muted">Session-only credential</span></article>
    <article class="panel stat-card"><span class="eyebrow">METADATA RECEIPTS</span><strong>${Number(status.metadata_count || 0)}</strong><span class="muted">Last ${esc(date(status.last_metadata_at))}</span></article>`;
}
function mediaLabel(event: ViewerEvent): string {
  const video = media(event.media, "video"); const thumb = media(event.media, "thumbnail");
  if (!video && !thumb) return "Metadata only";
  const expiry = video?.retain_until || thumb?.retain_until;
  return expiry && isExpired(expiry) ? "Media expired" : `${video ? "Video" : ""}${video && thumb ? " + " : ""}${thumb ? "thumbnail" : ""} stored`;
}
function renderEvents(page: EventPage): void {
  const list = document.querySelector<HTMLDivElement>("#events-list")!;
  if (!page.events.length) { list.innerHTML = `<div class="panel empty-card"><span class="empty-icon">—</span><h3>No synchronized events yet</h3><p>When the phone acknowledges an event, it will appear here. Local-only events stay on the device.</p></div>`; } else {
    list.innerHTML = page.events.map((event) => `<button class="event-row ${state.selected?.event_id === event.event_id ? "selected" : ""}" data-event-id="${esc(event.event_id)}"><span class="event-leading"><span class="event-marker"></span><span><strong>${esc(event.kind)}</strong><small>${esc(date(event.created_at))}</small></span></span><span class="event-middle"><strong>${esc(duration(event.duration_ms))}</strong><small>${esc(event.event_id.slice(0, 16))}</small></span><span class="event-trailing"><span class="media-chip">${esc(mediaLabel(event))}</span><span aria-hidden="true">›</span></span></button>`).join("");
    list.querySelectorAll<HTMLButtonElement>("[data-event-id]").forEach((button) => button.addEventListener("click", () => { state.selected = page.events.find((event) => event.event_id === button.dataset.eventId) || null; renderEvents(page); renderDetail(); }));
  }
  const pagination = document.querySelector<HTMLDivElement>("#pagination")!;
  pagination.innerHTML = `<button class="quiet-button" id="previous" ${state.offset === 0 ? "disabled" : ""}>← Newer</button><span>Showing ${page.events.length ? state.offset + 1 : 0}–${state.offset + page.events.length}</span><button class="quiet-button" id="next" ${page.has_more ? "" : "disabled"}>Older →</button>`;
  document.querySelector<HTMLButtonElement>("#previous")!.addEventListener("click", () => { state.offset = Math.max(0, state.offset - PAGE_SIZE); refreshEvents(); });
  document.querySelector<HTMLButtonElement>("#next")!.addEventListener("click", () => { state.offset += PAGE_SIZE; refreshEvents(); });
}
function renderDetail(): void {
  const slot = document.querySelector<HTMLDivElement>("#detail")!; const event = state.selected;
  if (!event) { slot.innerHTML = ""; return; }
  const video = media(event.media, "video"); const thumb = media(event.media, "thumbnail");
  slot.innerHTML = `<article class="panel detail-panel"><div class="detail-heading"><div><p class="eyebrow">EVENT DETAIL</p><h2>${esc(event.kind)} <span class="detail-id">${esc(event.event_id.slice(0, 18))}</span></h2></div><button class="quiet-button" id="close-detail">Close</button></div><div class="detail-facts"><div><span>Created</span><strong>${esc(date(event.created_at))}</strong></div><div><span>Server acknowledged</span><strong>${esc(date(event.acknowledged_at || event.received_at))}</strong></div><div><span>Local expiry</span><strong>${esc(date(event.expires_at))}</strong></div><div><span>Local media</span><strong>${event.local_media_deleted === true ? "Deleted after upload" : event.local_media_deleted === false ? "Present on device" : "Not reported"}</strong></div></div><div class="media-rows"><div class="media-row"><div><strong>Encrypted video</strong><small>${video ? `${bytes(video.size_bytes)} · expires ${date(video.retain_until)}` : "Not uploaded"}</small></div><button class="secondary" data-download="video" ${!video || isExpired(video.retain_until) ? "disabled" : ""}>Download .ftwclip</button></div><div class="media-row"><div><strong>Encrypted thumbnail</strong><small>${thumb ? `${bytes(thumb.size_bytes)} · expires ${date(thumb.retain_until)}` : "Not uploaded"}</small></div><button class="secondary" data-download="thumbnail" ${!thumb || isExpired(thumb.retain_until) ? "disabled" : ""}>Download .ftwclip</button></div></div><p class="detail-note">Media downloads are encrypted FTW envelopes. This browser does not decrypt or persist them, and the current Worker does not provide protect or server-delete controls.</p><div id="download-status" class="inline-status"></div></article>`;
  document.querySelector<HTMLButtonElement>("#close-detail")!.addEventListener("click", () => { state.selected = null; renderDetail(); renderEvents(state.page!); });
  slot.querySelectorAll<HTMLButtonElement>("[data-download]").forEach((button) => button.addEventListener("click", () => downloadMedia(event, button.dataset.download as "video" | "thumbnail")));
}
async function downloadMedia(event: ViewerEvent, kind: "video" | "thumbnail"): Promise<void> {
  const target = document.querySelector<HTMLDivElement>("#download-status"); if (target) target.textContent = `Requesting encrypted ${kind}…`;
  try {
    const response = await api().downloadMedia(event.event_id, kind);
    if (!response.ok) throw new ApiError(response.status === 410 ? "Media has expired on the server" : `Media request failed (${response.status})`, response.status, response.status === 410 ? "media_expired" : "media_failed");
    const blob = await response.blob(); const objectUrl = URL.createObjectURL(blob); const link = document.createElement("a"); link.href = objectUrl; link.download = `${event.event_id}.${kind}.ftwclip`; link.click(); setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    if (target) target.textContent = "Download started. The encrypted file was not retained by this viewer.";
  } catch (error) { if (target) target.textContent = errorMessage(error); }
}
async function refreshEvents(): Promise<void> {
  try { state.page = await api().getEvents(state.offset, PAGE_SIZE); renderEvents(state.page); renderDetail(); } catch (error) { document.querySelector<HTMLDivElement>("#events-list")!.innerHTML = `<div class="panel empty-card"><h3>Could not load events</h3><p>${esc(errorMessage(error))}</p></div>`; }
}
async function refresh(): Promise<void> {
  if (!state.api) return;
  state.loading = true;
  try { state.status = await api().getStatus(); renderStatus(state.status); await refreshEvents(); }
  catch (error) { document.querySelector<HTMLDivElement>("#status-panel")!.innerHTML = `<div class="panel empty-card"><h3>Connection needs attention</h3><p>${esc(errorMessage(error))}</p><button class="secondary" id="edit-connection">Edit connection</button></div>`; document.querySelector<HTMLButtonElement>("#edit-connection")?.addEventListener("click", () => renderConnection(errorMessage(error))); }
  finally { state.loading = false; }
}
async function connect(form: FormData): Promise<void> {
  state.endpoint = normalizeEndpoint(String(form.get("endpoint") || "")); state.deviceId = String(form.get("deviceId") || "").trim(); state.token = String(form.get("token") || "").trim();
  if (!/^https:\/\/[^\s]+$/i.test(state.endpoint)) { renderConnection("Use an HTTPS Worker endpoint."); return; }
  sessionSave(); state.api = new FtwApi(state.endpoint, state.deviceId, state.token); renderShell("Connecting to the device…");
}

if (state.endpoint && state.deviceId && state.token) { state.api = new FtwApi(state.endpoint, state.deviceId, state.token); renderShell(); } else renderConnection();
