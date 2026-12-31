//! Profiles: the YAML file that says what the core does.

#[macro_use]
pub(crate) mod decode;
pub mod raw;
#[cfg(test)]
pub(crate) mod tests;
mod value;

pub use value::{Map, Value};
