pub(crate) mod browser;
mod carrier;
pub(crate) mod client;
pub(crate) mod connector;
mod h2_io;
mod h3;
pub(crate) mod quic_congestion;
pub(crate) mod quic_profile;
mod server;
mod stream;
pub(crate) mod wire;

pub(crate) use server::{Endpoints, XhttpServer};
pub(crate) use stream::Body as ResponseBody;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod lifecycle_tests;
