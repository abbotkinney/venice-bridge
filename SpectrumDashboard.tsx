import React, { useEffect, useState } from "react";

type Radio = {
  radio_id: string;
  registration: {
    node_id: string;
    display_name: string;
    manufacturer?: string | null;
    model: string;
    firmware_version?: string | null;
    bands_mhz: number[];
    supported_channel_widths_mhz: number[];
    radio_role: string;
    capabilities: {
      supports_afc: boolean;
      supports_gvp: boolean;
      supports_mesh: boolean;
    };
    authorization: {
      class: string;
      status: string;
      provider?: string | null;
      expires_at?: string | null;
    };
  };
  last_seen_at?: string | null;
  last_heartbeat?: {
    online: boolean;
    channel_utilization_percent?: number | null;
    noise_floor_dbm?: number | null;
    packet_loss_percent?: number | null;
    rssi_dbm?: number | null;
  } | null;
};

type Props = {
  apiBaseUrl: string;
  apiToken: string;
};

export default function SpectrumDashboard({ apiBaseUrl, apiToken }: Props) {
  const [radios, setRadios] = useState<Radio[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();

    async function load() {
      try {
        const response = await fetch(`${apiBaseUrl.replace(/\/$/, "")}/api/v1/radios`, {
          headers: { Authorization: `Bearer ${apiToken}` },
          signal: controller.signal,
        });
        if (!response.ok) throw new Error(`Spectrum API returned HTTP ${response.status}`);
        const data = (await response.json()) as Radio[];
        if (active) {
          setRadios(data);
          setError(null);
        }
      } catch (err) {
        if (active && !(err instanceof DOMException && err.name === "AbortError")) {
          setError(err instanceof Error ? err.message : "Unable to load radio inventory");
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    load();
    return () => {
      active = false;
      controller.abort();
    };
  }, [apiBaseUrl, apiToken]);

  if (loading) return <section aria-live="polite">Loading radio inventory…</section>;
  if (error) return <section role="alert">Spectrum Manager unavailable: {error}</section>;

  return (
    <section aria-label="Spectrum Manager radio inventory">
      <header>
        <h2>Spectrum Manager</h2>
        <p>{radios.length} registered radio{radios.length === 1 ? "" : "s"}</p>
      </header>
      {radios.length === 0 ? <p>No radios registered yet.</p> : (
        <div className="spectrum-radio-list">
          {radios.map((radio) => {
            const r = radio.registration;
            const online = radio.last_heartbeat?.online === true;
            return (
              <article key={radio.radio_id} className="spectrum-radio-card">
                <h3>{r.display_name}</h3>
                <p>{r.node_id} · {r.manufacturer || "Unknown manufacturer"} {r.model}</p>
                <dl>
                  <div><dt>Connection</dt><dd>{online ? "Reported online" : "Offline / not reporting"}</dd></div>
                  <div><dt>Band support</dt><dd>{r.bands_mhz.map((v) => `${(v / 1000).toFixed(v % 1000 ? 3 : 0)} GHz`).join(", ") || "Not reported"}</dd></div>
                  <div><dt>Channel widths</dt><dd>{r.supported_channel_widths_mhz.map((v) => `${v} MHz`).join(", ") || "Not reported"}</dd></div>
                  <div><dt>AFC integration</dt><dd>{r.capabilities.supports_afc ? "Reported capable" : "Not reported"}</dd></div>
                  <div><dt>GVP capability</dt><dd>{r.capabilities.supports_gvp ? "Reported capable" : "Not reported"}</dd></div>
                  <div><dt>Authorization report</dt><dd>{r.authorization.status} ({r.authorization.class})</dd></div>
                  <div><dt>Last seen</dt><dd>{radio.last_seen_at ? new Date(radio.last_seen_at).toLocaleString() : "Never"}</dd></div>
                </dl>
                <small>Capability and authorization values are device/provider reports, not an independent legal authorization decision.</small>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
