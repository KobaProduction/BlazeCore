use super::*;
#[derive(Clone, PartialEq, Message)]
pub(super) struct Site {
    #[prost(string, tag = "1")]
    pub(super) code: String,
    #[prost(message, repeated, tag = "2")]
    pub(super) domains: Vec<Domain>,
}
#[derive(Clone, PartialEq, Message)]
pub(super) struct Sites {
    #[prost(message, repeated, tag = "1")]
    pub(super) entries: Vec<Site>,
}
#[derive(Clone, PartialEq, Message)]
pub(super) struct GeoIp {
    #[prost(string, tag = "1")]
    pub(super) code: String,
    #[prost(message, repeated, tag = "2")]
    pub(super) cidrs: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    pub(super) reverse: bool,
}
#[derive(Clone, PartialEq, Message)]
pub(super) struct GeoIps {
    #[prost(message, repeated, tag = "1")]
    pub(super) entries: Vec<GeoIp>,
}
