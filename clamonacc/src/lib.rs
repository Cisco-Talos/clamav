//! The on-access scanner client.
#![deny(unsafe_code)]
#[cfg(test)]
extern crate self as clamonacc;
pub mod ddd;
pub mod error;
pub mod eventloop;
pub mod excludes;
pub mod fanotify;
pub mod kernel;
pub mod options;
pub mod policy;
pub mod pool;
pub mod queue;
pub mod traversal;
pub mod wire;
pub mod worker;

pub mod cli;

#[cfg(test)]
mod test_support;
