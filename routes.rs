use axum::{
    extract::{Path, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
    Json, Router,
};
use chrono::Utc;
use std::sync::Arc;

use crate::{
    models::{ErrorResponse, HealthResponse, Heartbeat, RadioRecord, RadioRegistration},
    state::AppState,
};

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(health))
        .route("/api/v1/radios", get(list_radios))
        .route("/api/v1/radios/:radio_id", get(get_radio).put(put_radio))
        .route("/api/v1/radios/:radio_id/heartbeat", post(heartbeat))
        .with_state(state)
}

fn authorized(headers: &HeaderMap, state: &AppState) -> bool {
    if state.api_token.len() < 32 { return false; }
    let expected = format!("Bearer {}", state.api_token);
    headers.get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| constant_time_eq(v.as_bytes(), expected.as_bytes()))
        .unwrap_or(false)
}

// Constant-time byte comparison for equal-length values.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok", service: "venice-spectrum-manager", version: env!("CARGO_PKG_VERSION") })
}

async fn list_radios(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<RadioRecord>>, (StatusCode, Json<ErrorResponse>)> {
    require_auth(&headers, &state)?;
    let radios = state.radios.read().await;
    let mut result: Vec<_> = radios.values().cloned().collect();
    result.sort_by(|a, b| a.radio_id.cmp(&b.radio_id));
    Ok(Json(result))
}

async fn get_radio(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(radio_id): Path<String>,
) -> Result<Json<RadioRecord>, (StatusCode, Json<ErrorResponse>)> {
    require_auth(&headers, &state)?;
    let radios = state.radios.read().await;
    radios.get(&radio_id).cloned().map(Json)
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: "radio_not_found".into() })))
}

async fn put_radio(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(radio_id): Path<String>,
    Json(registration): Json<RadioRegistration>,
) -> Result<(StatusCode, Json<RadioRecord>), (StatusCode, Json<ErrorResponse>)> {
    require_auth(&headers, &state)?;
    if radio_id.trim().is_empty() || radio_id.len() > 128 || registration.node_id.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: "invalid_radio_or_node_id".into() })));
    }
    if registration.display_name.trim().is_empty() || registration.model.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: "display_name_and_model_required".into() })));
    }

    let mut radios = state.radios.write().await;
    let now = Utc::now();
    let record = if let Some(existing) = radios.get_mut(&radio_id) {
        existing.registration = registration;
        existing.updated_at = now;
        existing.clone()
    } else {
        let record = RadioRecord {
            radio_id: radio_id.clone(),
            registration,
            created_at: now,
            updated_at: now,
            last_seen_at: None,
            last_heartbeat: None,
        };
        radios.insert(radio_id, record.clone());
        record
    };
    Ok((StatusCode::OK, Json(record)))
}

async fn heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(radio_id): Path<String>,
    Json(payload): Json<Heartbeat>,
) -> Result<Json<RadioRecord>, (StatusCode, Json<ErrorResponse>)> {
    require_auth(&headers, &state)?;
    if payload.channel_utilization_percent.is_some_and(|v| !(0.0..=100.0).contains(&v))
        || payload.packet_loss_percent.is_some_and(|v| !(0.0..=100.0).contains(&v)) {
        return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error: "telemetry_percent_out_of_range".into() })));
    }
    let mut radios = state.radios.write().await;
    let record = radios.get_mut(&radio_id)
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(ErrorResponse { error: "radio_not_found".into() })))?;
    record.last_seen_at = Some(Utc::now());
    record.updated_at = Utc::now();
    record.last_heartbeat = Some(payload);
    Ok(Json(record.clone()))
}

fn require_auth(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    if authorized(headers, state) { Ok(()) }
    else { Err((StatusCode::UNAUTHORIZED, Json(ErrorResponse { error: "unauthorized".into() }))) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn sample_registration() -> RadioRegistration {
        RadioRegistration {
            node_id: "node-01".into(),
            display_name: "Test radio".into(),
            manufacturer: None,
            model: "test-model".into(),
            firmware_version: None,
            serial_number: None,
            fcc_id: None,
            bands_mhz: vec![2400, 5000, 6000],
            supported_channel_widths_mhz: vec![20, 40, 80],
            radio_role: "fixed".into(),
            capabilities: crate::models::RadioCapabilities {
                wifi_standard: vec!["802.11ax".into()],
                supports_afc: true,
                supports_gvp: false,
                supports_ap_mode: true,
                supports_client_mode: true,
                supports_mesh: false,
                supports_monitor_mode: false,
            },
            authorization: crate::models::AuthorizationReport {
                class: "standard_power".into(),
                status: "unknown".into(),
                provider: None,
                last_successful_contact: None,
                expires_at: None,
                authorized_channels: vec![],
            },
        }
    }

    #[tokio::test]
    async fn health_is_public() {
        let app = router(Arc::new(AppState::new("a".repeat(40))));
        let response = app.oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn protected_endpoint_rejects_missing_token() {
        let app = router(Arc::new(AppState::new("a".repeat(40))));
        let response = app.oneshot(Request::builder().uri("/api/v1/radios").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn register_and_read_radio() {
        let token = "test-token-value-that-is-longer-than-32".to_string();
        let app = router(Arc::new(AppState::new(token.clone())));
        let body = serde_json::to_vec(&sample_registration()).unwrap();
        let req = Request::builder()
            .method("PUT")
            .uri("/api/v1/radios/radio-01")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body)).unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let req = Request::builder().uri("/api/v1/radios/radio-01")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty()).unwrap();
        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let _ = response.into_body().collect().await.unwrap();
    }
}
