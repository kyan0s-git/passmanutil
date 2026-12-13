//! passmanutil — an offline password manager utility.
//!
//! The library is split into small, independently tested modules; the CLI in
//! `main.rs` is a thin layer over them.

pub mod clipboard;
pub mod confirm;
pub mod crypto;
pub mod formats;
pub mod generator;
pub mod insights;
pub mod merge;
pub mod model;
pub mod rng;
pub mod shred;
pub mod storage;
pub mod totp;
pub mod tui;
pub mod util;
pub mod vaultfile;
