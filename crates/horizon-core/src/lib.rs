#![forbid(unsafe_code)]
//! HZ-001 source-only contract and non-authorizing reference policy.
//! No server, network, storage backend or execution authority.
pub mod advisory;
pub mod catalogue;
pub mod dispatch;
pub mod federation;
pub mod gateway;
pub mod gateway_fence;
pub mod managed;
pub mod planes;
pub mod policy;
pub mod recovery;
pub mod release_gate;
pub mod selection;
pub mod terminal;
pub mod workforce;
pub mod zonal_v2;
