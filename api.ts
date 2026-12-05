export type DeviceStatus = {
  device_id: string;
  state: string;
  owner_label?: string | null;
  created_at: number;
  activated_at?: number | null;
  expires_at?: number | null;
  metadata_count?: number;
  last_metadata_at?: number | null;
};

export type MediaObject = {
  media_kind: "video" | "thumbnail";
  size_bytes: number;
  uploaded_at: number;
  retain_until: number;
};

export type ViewerEvent = {
  event_id: string;
  device_id: string;
  created_at: number;
  kind: string;
  duration_ms: number;
  expires_at: number;
  received_at: number;
  acknowledged_at: number;
  duplicate?: boolean;
  media: MediaObject[];
  local_media_deleted?: boolean | null;
};

export type EventPage = {
  events: ViewerEvent[];
  limit: number;
  offset: number;
  has_more: boolean;
};

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code = "request_failed") {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function normalizeEndpoint(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

export class FtwApi {
  constructor(private readonly endpoint: string, private readonly deviceId: string, private readonly token: string) {}

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${this.token}`);
    headers.set("Accept", "application/json");
    const response = await fetch(`${this.endpoint}${path}`, { ...init, headers });
    const text = await response.text();
    let body: unknown = null;
    try { body = text ? JSON.parse(text) : null; } catch { body = null; }
    if (!response.ok) {
      const errorBody = body as { error?: string } | null;
      throw new ApiError(errorBody?.error || `Request failed (${response.status})`, response.status, errorBody?.error || "request_failed");
    }
    return body as T;
  }

  getStatus(): Promise<DeviceStatus> {
    return this.request<DeviceStatus>(`/v1/devices/${encodeURIComponent(this.deviceId)}/status`);
  }

  getEvents(offset: number, limit = 20): Promise<EventPage> {
    return this.request<EventPage>(`/v1/devices/${encodeURIComponent(this.deviceId)}/events?offset=${offset}&limit=${limit}`);
  }

  downloadMedia(eventId: string, kind: "video" | "thumbnail"): Promise<Response> {
    const path = `/v1/devices/${encodeURIComponent(this.deviceId)}/events/${encodeURIComponent(eventId)}/media/${kind}`;
    return fetch(`${this.endpoint}${path}`, { headers: { Authorization: `Bearer ${this.token}` } });
  }
}
