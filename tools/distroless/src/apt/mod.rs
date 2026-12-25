//! Reads Debian repositories and solves the dependencies of packages.

mod fetch;
mod index;
mod manifest;
mod proxy;
mod release;
mod resolve;
mod solve;
#[cfg(test)]
mod tests;
mod yaml;

pub use fetch::Fetcher;
pub use manifest::Manifest;
pub use release::Resolver;
