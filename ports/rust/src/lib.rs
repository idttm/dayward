//! Dayward wire 0.2 (Dayward 0.7, hybrid post-quantum) protocol primitives. Untrusted decoded data is not authenticated.
//! Applications must persist state atomically and gate irreversible effects on human action.
#![forbid(unsafe_code)]
pub mod crypto;
pub mod messages;
pub mod one_scan;
pub mod pq;
pub mod state;
pub mod transport;
pub mod wire;

/// Value-free protocol failure; peer data and capabilities must never enter logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

pub mod conformance;
pub mod connect;

#[cfg(feature = "http-client")]
pub mod http_client;

/// Compiles and runs the README example with the documentation tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
