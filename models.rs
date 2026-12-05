use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RadioCapabilities {
    #[serde(default)]
    pub wifi_standard: Vec<String>,
    #[serde(default)]
    pub supports_afc: bool,
    #[serde(default)]
    pub supports_gvp: bool,
    #[serde(default)]
    pub supports_ap_mode: bool,
    #[serde(default)]
    pub supports_client_mode: bool,
    #[serde(default)]
    pub supports_mesh: bool,
    #[serde(default)]
    pub supports_monitor_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuthorizationReport {
    pub class: String,
    pub status: String,
    pub provider: Option<String>,
    pub last_successful_contact: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub authorized_channels: Vec<AuthorizedChannel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedChannel {
    pub center_frequency_mhz: u32,
    pub bandwidth_mhz: u16,
    pub max_eirp_dbm: f32,
    pub source_reference: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadioRegistration {
    pub node_id: String,
    pub display_name: String,
    pub manufacturer: Option<String>,
    pub model: String,
    pub firmware_version: Option<String>,
    pub serial_number: Option<String>,
    pub fcc_id: Option<String>,
    pub bands_mhz: Vec<u32>,
    pub supported_channel_widths_mhz: Vec<u16>,
    pub radio_role: String,
    pub capabilities: RadioCapabilities,
    pub authorization: AuthorizationReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadioRecord {
    pub radio_id: String,
    pub registration: RadioRegistration,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub last_heartbeat: Option<Heartbeat>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heartbeat {
    pub observed_at: DateTime<Utc>,
    pub online: bool,
    pub channel_utilization_percent: Option<f32>,
    pub noise_floor_dbm: Option<f32>,
    pub packet_loss_percent: Option<f32>,
    pub rssi_dbm: Option<i16>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}
