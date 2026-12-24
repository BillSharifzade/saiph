//! Everything the agent and the backend must agree on.
//!
//! The service catalog, parsers and detectors live here so that the same code
//! can run on the device or in the backend, depending on policy.

pub mod catalog;
pub mod classify;
pub mod crypto;
pub mod model;
pub mod parse;
pub mod policy;
pub mod redact;
pub mod webchannel;
