//! The preflate prep step for Lysis.

pub mod format;

use der::asn1::ObjectIdentifier;
use lysis_plugin::proto::{Forwarded, Offer};
use lysis_plugin::serve::Transform;

/// The plugin's id.
pub const PLUGIN_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.1");
/// The preflate prep step.
pub const PREP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.1.2.1");
/// The format it writes and reads.
pub const FORMAT: u64 = 1;
/// The most prepped octets per input octet.
pub const MAX_EXPANSION: u64 = 1032;

/// The plugin.
#[derive(Debug, Default)]
pub struct Preflate;

impl Transform for Preflate {
    fn hello(&self) -> (String, Vec<Offer>) {
        (String::new(), Vec::new())
    }
    fn memory(&mut self, _: &ObjectIdentifier, _: u64, _: &[u8]) -> Result<u64, String> {
        Err("not yet".into())
    }
    fn forward(&mut self, _: &ObjectIdentifier, _: Vec<u8>, _: u64) -> Result<Forwarded, String> {
        Err("not yet".into())
    }
    fn inverse(
        &mut self,
        _: &ObjectIdentifier,
        _: u64,
        _: &[u8],
        _: Vec<u8>,
        _: u64,
    ) -> Result<Vec<u8>, String> {
        Err("not yet".into())
    }
}
