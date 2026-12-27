//! AnyTLS Server Handler
//!
//! Implements TcpServerHandler for AnyTLS protocol.
//! This handler:
//! 1. Authenticates clients via SHA256(password)
//! 2. Creates an AnyTlsSession with all routing dependencies
//! 3. Runs the session which handles streams internally

use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

use crate::address::NetLocation;
use crate::anytls::anytls_padding::PaddingFactory;
use crate::anytls::anytls_server_session::{AnyTlsSession, ServerRoutes, ServerSessionOptions};
use crate::async_stream::AsyncStream;

use crate::copy_bidirectional::copy_bidirectional;
use crate::inbound_access::{AccessSession, anytls_key, authenticated_setup};

use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
use crate::util::write_all;

pub(crate) enum Authentication {
    Static {
        users: HashMap<[u8; 32], String>,
        prefixes: HashSet<[u8; 8]>,
    },
    Managed,
}

impl Authentication {
    pub(crate) fn from_passwords(users: impl IntoIterator<Item = (String, String)>) -> Self {
        let users: HashMap<_, _> = users
            .into_iter()
            .map(|(name, password)| (super::password_hash(&password), name))
            .collect();
        let prefixes = users
            .keys()
            .map(|hash| hash[..8].try_into().expect("AnyTLS hash prefix"))
            .collect();
        Self::Static { users, prefixes }
    }
}

impl std::fmt::Debug for Authentication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static { .. } => formatter.write_str("Static"),
            Self::Managed => formatter.write_str("Managed"),
        }
    }
}

struct Authorized {
    user_name: String,
    session: Option<AccessSession>,
}

/// AnyTLS server handler implementing TcpServerHandler
///
/// This handler receives a post-TLS stream and handles AnyTLS protocol.
/// It authenticates the client, creates a session with routing dependencies,
/// and runs the session which handles all streams internally.
#[derive(Debug)]
pub struct AnyTlsServerHandler {
    egress: crate::socket_util::EgressSockets,
    authentication: Authentication,
    /// Padding factory for traffic obfuscation
    padding: Arc<PaddingFactory>,
    routes: ServerRoutes,
    resources: Arc<crate::resources::ResourceScope>,
    /// Fallback destination for failed authentication
    fallback: Option<NetLocation>,
}

impl AnyTlsServerHandler {
    /// Create an isolated handler with static credentials.
    #[cfg(test)]
    pub fn new(
        users: Vec<(String, String)>,
        padding: Arc<PaddingFactory>,
        routes: ServerRoutes,
        fallback: Option<NetLocation>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        Self::for_runtime(
            Authentication::from_passwords(users),
            padding,
            routes,
            fallback,
            &crate::tcp::chain_builder::ClientTransportFactory::new(
                resources,
                crate::thread_util::WorkerCount::STANDALONE,
                &Arc::default(),
                &crate::socket_util::EgressSockets::Standalone,
            ),
        )
    }

    pub(crate) fn for_runtime(
        authentication: Authentication,
        padding: Arc<PaddingFactory>,
        routes: ServerRoutes,
        fallback: Option<NetLocation>,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> Self {
        Self {
            authentication,
            padding,
            routes,
            resources: factory.resources().clone(),
            egress: factory.egress().clone(),
            fallback,
        }
    }
}

#[async_trait]
impl TcpServerHandler for AnyTlsServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut reader = StreamReader::new();
        let Some(authorized) = self.authenticate(&mut server_stream, &mut reader).await? else {
            if let (Authentication::Static { .. }, Some(fallback)) =
                (&self.authentication, &self.fallback)
            {
                return self.fallback_to_dest(server_stream, reader, fallback).await;
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "AnyTLS authentication failed",
            ));
        };
        reader.consume(32);
        authenticated_setup(
            authorized.session,
            self.start_session(server_stream, reader, authorized.user_name),
        )
        .await
    }
}

impl AnyTlsServerHandler {
    async fn authenticate(
        &self,
        stream: &mut Box<dyn AsyncStream>,
        reader: &mut StreamReader,
    ) -> io::Result<Option<Authorized>> {
        match &self.authentication {
            Authentication::Static { users, prefixes } => {
                // Preserve fallback for short non-AnyTLS requests without consuming bytes.
                if !prefixes.contains(reader.peek_slice(stream, 8).await?) {
                    return Ok(None);
                }
                let hash = reader.peek_slice(stream, 32).await?;
                Ok(users.get(hash).map(|name| Authorized {
                    user_name: name.clone(),
                    session: None,
                }))
            }
            Authentication::Managed => self.authenticate_managed(stream, reader).await,
        }
    }
    async fn authenticate_managed(
        &self,
        stream: &mut Box<dyn AsyncStream>,
        reader: &mut StreamReader,
    ) -> io::Result<Option<Authorized>> {
        let key = anytls_key(reader.peek_slice(stream, 32).await?);
        Ok(self
            .resources
            .inbound_access()
            .login(key)
            .map(|session| Authorized {
                user_name: "managed".into(),
                session: Some(session),
            }))
    }

    async fn start_session(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut reader: StreamReader,
        user_name: String,
    ) -> io::Result<TcpServerSetupResult> {
        skip_padding(&mut server_stream, &mut reader).await?;
        let options = ServerSessionOptions {
            routes: self.routes.clone(),
            user_name,
        };
        let session = AnyTlsSession::new_server_with_initial_data(
            server_stream,
            self.padding.clone(),
            options,
            reader.unparsed_data_owned(),
            &self.resources,
        );
        // Keep the session outside the handshake timeout, but owned by the caller.
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) = session.run().await {
                log::debug!("AnyTLS session ended: {}", e);
            }
        })))
    }
    /// Forward the connection to a fallback destination when authentication fails.
    ///
    /// This makes the server indistinguishable from a legitimate server by transparently
    /// proxying failed auth attempts to the configured fallback destination.
    async fn fallback_to_dest(
        &self,
        client_stream: Box<dyn AsyncStream>,
        reader: StreamReader,
        fallback: &NetLocation,
    ) -> std::io::Result<TcpServerSetupResult> {
        let dest_stream = self
            .connect_fallback(fallback, reader.unparsed_data())
            .await?;

        log::debug!("AnyTLS FALLBACK: Spawning bidirectional copy");

        // Return the transfer to the caller so cancellation owns the entire connection.
        Ok(TcpServerSetupResult::Session(Box::pin(relay(
            client_stream,
            dest_stream,
        ))))
    }
    async fn connect_fallback(
        &self,
        fallback: &NetLocation,
        unconsumed_data: &[u8],
    ) -> io::Result<Box<dyn AsyncStream>> {
        log::debug!("AnyTLS FALLBACK: Connecting to fallback: {}", fallback);
        let dest_addr =
            crate::resolver::resolve_single_address(&self.routes.resolver, fallback).await?;

        log::debug!("AnyTLS FALLBACK: Resolved {} to {}", fallback, dest_addr);

        let socket = self.egress.tcp_for(None, dest_addr)?;
        let mut dest_stream: Box<dyn AsyncStream> = Box::new(socket.connect(dest_addr).await?);

        log::debug!(
            "AnyTLS FALLBACK: Connected to fallback, forwarding {} bytes",
            unconsumed_data.len()
        );

        // Forward the unconsumed data (auth header that the client sent)
        if !unconsumed_data.is_empty() {
            write_all(&mut dest_stream, unconsumed_data).await?;
            dest_stream.flush().await?;
        }
        Ok(dest_stream)
    }
}
async fn skip_padding(
    server_stream: &mut Box<dyn AsyncStream>,
    reader: &mut StreamReader,
) -> io::Result<()> {
    let mut padding_len = reader.read_u16_be(server_stream).await? as usize;

    // Skip padding bytes (consume them from the reader)
    while padding_len > 0 {
        let chunk = padding_len.min(8192);
        reader.read_slice(&mut **server_stream, chunk).await?;
        padding_len -= chunk;
    }
    Ok(())
}
async fn relay(mut client_stream: Box<dyn AsyncStream>, mut dest_stream: Box<dyn AsyncStream>) {
    let result = copy_bidirectional(
        &mut *client_stream,
        &mut *dest_stream,
        false, // client doesn't need initial flush
        false, // dest doesn't need initial flush
    )
    .await;

    futures::join!(
        crate::util::shutdown_stream(&mut client_stream),
        crate::util::shutdown_stream(&mut dest_stream),
    );

    if let Err(e) = result {
        log::debug!("AnyTLS FALLBACK: Connection ended: {}", e);
    } else {
        log::debug!("AnyTLS FALLBACK: Connection completed");
    }
}

#[cfg(test)]
mod tests;
