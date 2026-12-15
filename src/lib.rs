//! vestigium — assemble an email address's public digital footprint.
//!
//! The crate is split so the binary is a thin shell over testable parts:
//! [`sources`] query one service each, [`engine`] runs them concurrently and
//! records what happened to every one, [`correlate`] folds their disagreeing
//! breach names into a single timeline, and [`report`] renders it.

pub mod cache;
pub mod cli;
pub mod config;
pub mod correlate;
pub mod diff;
pub mod engine;
pub mod http;
pub mod model;
pub mod output;
pub mod redact;
pub mod remediate;
pub mod report;
pub mod sources;
pub mod target;
