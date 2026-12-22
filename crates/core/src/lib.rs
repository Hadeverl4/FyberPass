//! Platform-independent core: vault encryption, the IPC protocol, and the
//! session logic the vault service runs. No Windows calls live here.

pub mod gen;
pub mod journal;
pub mod model;
pub mod proto;
pub mod server;
pub mod site;
pub mod vault;

/// Minimum length, in characters, of a master password.
pub const MIN_MASTER_LEN: usize = 12;
/// Maximum length, in bytes, of the anti-phishing phrase.
pub const MAX_PHRASE_LEN: usize = 128;
