//! Recovered FTW spare-phone runtime, kept isolated from the active Venice Bridge
//! protocol until the legacy frame registry and current BeachBoard registry are reconciled.
//!
//! This crate reuses the historical Mesh/App/LoRa/Voice implementation as one
//! compilable unit. It is not yet the production Android/JNI boundary.

pub mod app;
pub mod lora;
pub mod mesh;
pub mod node;
pub mod store;
pub mod voice;

pub use node::{call, poll, Node};
