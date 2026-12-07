//! Recovered FTW spare-phone runtime, isolated from the active Venice Bridge
//! application modules while the two generations' wire registries are reconciled.
//!
//! The crate owns the legacy Mesh/App/LoRa/voice-note loop. Platform adapters call
//! node::call / node::poll; deterministic tests exercise the same loop without Android.

pub mod app;
pub mod lora;
pub mod mesh;
pub mod node;
pub mod store;
pub mod voice;

#[cfg(target_os = "android")]
mod jni_api;

pub use node::{call, poll};
