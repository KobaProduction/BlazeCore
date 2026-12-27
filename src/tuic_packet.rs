//! TUIC v5 wire header shared by client and server UDP senders.
use bytes::{Bytes, BytesMut};

pub(crate) const COMMAND_TYPE_PACKET: u8 = 2;
pub(crate) struct Header {
    pub(crate) assoc_id: u16,
    pub(crate) packet_id: u16,
    pub(crate) address: Bytes,
}
impl Header {
    pub(crate) fn encode(&self, id: u8, total: u8, payload: &[u8]) -> Bytes {
        let address: &[u8] = if id == 0 { &self.address } else { &[0xff] };
        let mut frame = BytesMut::with_capacity(10 + address.len() + payload.len());
        frame.extend_from_slice(&[5, COMMAND_TYPE_PACKET]);
        frame.extend_from_slice(&self.assoc_id.to_be_bytes());
        frame.extend_from_slice(&self.packet_id.to_be_bytes());
        frame.extend_from_slice(&[total, id]);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(address);
        frame.extend_from_slice(payload);
        frame.freeze()
    }
}
