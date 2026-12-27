use super::invalid;
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpH2Params {
    #[serde(
        default,
        alias = "MaxConcurrentStreams",
        alias = "maxConcurrentStreams"
    )]
    pub max_concurrent_streams: u32,
    #[serde(
        default,
        alias = "MaxDecoderHeaderTableSize",
        alias = "maxDecoderHeaderTableSize"
    )]
    pub max_decoder_header_table_size: u32,
    #[serde(
        default,
        alias = "MaxEncoderHeaderTableSize",
        alias = "maxEncoderHeaderTableSize"
    )]
    pub max_encoder_header_table_size: u32,
    #[serde(default, alias = "MaxReadFrameSize", alias = "maxReadFrameSize")]
    pub max_read_frame_size: u32,
    #[serde(
        default,
        alias = "MaxReceiveBufferPerConnection",
        alias = "maxReceiveBufferPerConnection"
    )]
    pub max_receive_buffer_per_connection: u32,
    #[serde(
        default,
        alias = "MaxReceiveBufferPerStream",
        alias = "maxReceiveBufferPerStream"
    )]
    pub max_receive_buffer_per_stream: u32,
    #[serde(default, alias = "SendPingTimeout", alias = "sendPingTimeout")]
    pub send_ping_timeout: i64,
    #[serde(default, alias = "PingTimeout", alias = "pingTimeout")]
    pub ping_timeout: i64,
    #[serde(default, alias = "WriteByteTimeout", alias = "writeByteTimeout")]
    pub write_byte_timeout: i64,
    #[serde(
        default,
        alias = "PermitProhibitedCipherSuites",
        alias = "permitProhibitedCipherSuites"
    )]
    pub permit_prohibited_cipher_suites: bool,
    // These Go fields are transport-only and a function callback, respectively.
    #[serde(
        default,
        alias = "StrictMaxConcurrentRequests",
        alias = "strictMaxConcurrentRequests"
    )]
    pub strict_max_concurrent_requests: bool,
    #[serde(default, alias = "CountError", alias = "countError")]
    pub count_error: (),
}

impl XhttpH2Params {
    pub(in super::super) fn validate(&self) -> io::Result<()> {
        const MAX_WINDOW: u32 = 4 * 1024 * 1024 - 1;
        if self.max_read_frame_size != 0 && !(16384..=16777215).contains(&self.max_read_frame_size)
        {
            return Err(invalid(
                "XHTTP H2 frame size must be between 16384 and 16777215",
            ));
        }
        if self.max_decoder_header_table_size > MAX_WINDOW
            || self.max_encoder_header_table_size > MAX_WINDOW
            || self.max_receive_buffer_per_stream > MAX_WINDOW
            || (self.max_receive_buffer_per_connection != 0
                && !(65535..=MAX_WINDOW).contains(&self.max_receive_buffer_per_connection))
        {
            return Err(invalid(
                "invalid XHTTP H2 header table or receive window size",
            ));
        }
        Ok(())
    }

    pub(crate) fn apply(
        &self,
        builder: &mut h2::server::Builder,
        requests: u32,
        windows: (u32, u32),
    ) {
        if self.max_concurrent_streams != 0 {
            builder.max_concurrent_streams(requests.min(self.max_concurrent_streams));
        }
        if self.max_decoder_header_table_size != 0 {
            builder.header_table_size(self.max_decoder_header_table_size);
        }
        builder.max_encoder_header_table_size(match self.max_encoder_header_table_size {
            0 => 4096,
            size => size,
        });
        if self.max_read_frame_size != 0 {
            builder.max_frame_size(self.max_read_frame_size);
        }
        self.apply_windows(builder, windows);
    }
    fn apply_windows(&self, builder: &mut h2::server::Builder, windows: (u32, u32)) {
        if self.max_receive_buffer_per_stream != 0 {
            builder.initial_window_size(windows.0.min(self.max_receive_buffer_per_stream));
        }
        if self.max_receive_buffer_per_connection != 0 {
            builder.initial_connection_window_size(
                windows.1.min(self.max_receive_buffer_per_connection),
            );
        }
    }

    pub(crate) fn ping_schedule(&self) -> Option<(std::time::Duration, std::time::Duration)> {
        let idle = positive_nanos(self.send_ping_timeout)?;
        let timeout =
            positive_nanos(self.ping_timeout).unwrap_or(std::time::Duration::from_secs(15));
        Some((idle, timeout))
    }

    pub(crate) fn write_timeout(&self) -> Option<std::time::Duration> {
        positive_nanos(self.write_byte_timeout)
    }
}

fn positive_nanos(value: i64) -> Option<std::time::Duration> {
    (value > 0).then(|| std::time::Duration::from_nanos(value as u64))
}
