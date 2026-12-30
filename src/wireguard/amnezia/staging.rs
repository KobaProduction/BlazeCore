use super::super::{backend::Delta, live::Error};
use super::*;

struct Builder {
    config: Amnezia3Config,
    secret: StaticSecret,
    limiter: Arc<RateLimiter>,
    occupied: HashSet<u32>,
}

impl Builder {
    fn build(&self, mut delta: Delta, kept: Vec<Vec<IpNetwork>>) -> Result<Change, Error> {
        let peers = std::mem::take(&mut delta.add);
        let sessions = self.prepare_sessions(peers).map_err(|_| Error::Invalid)?;
        let ranges = kept.iter().chain(sessions.iter().map(|s| &s.allowed_ips));
        let routes = index_routes(ranges).map_err(|_| Error::Conflict)?;
        Ok(Change {
            delta,
            sessions,
            routes,
        })
    }
    fn prepare_sessions(&self, peers: Vec<PeerSettings>) -> io::Result<Vec<Session>> {
        // The provider reserves the low eight bits for per-peer session indices.
        if self.occupied.len() + peers.len() >= 1 << 24 {
            return Err(io::Error::other("too many AmneziaWG peers"));
        }
        let mut allocated = HashSet::new();
        let mut sessions = Vec::with_capacity(peers.len());
        for peer in peers {
            let index = self.session_index(&mut allocated);
            let tunnel = self.tunnel(&peer, index)?;
            sessions.push(Session {
                meter: peer.meter,
                observed: (0, 0),
                index,
                public_key: peer.public_key.0,
                allowed_ips: peer.allowed_ips,
                endpoint: peer.endpoint,
                tunnel,
            });
        }
        Ok(sessions)
    }

    fn session_index(&self, allocated: &mut HashSet<u32>) -> u32 {
        loop {
            let index = rand::random::<u32>() >> 8;
            if !self.occupied.contains(&index) && allocated.insert(index) {
                return index;
            }
        }
    }

    fn tunnel(&self, peer: &PeerSettings, index: u32) -> io::Result<Tunn> {
        Tunn::new_with_amnezia3(
            self.secret.clone(),
            PublicKey::from(peer.public_key.0),
            peer.preshared_key.as_ref().map(|key| key.0),
            peer.keepalive,
            index,
            Some(self.limiter.clone()),
            self.config.clone(),
        )
        .map_err(|_| io::Error::other("invalid AmneziaWG provider configuration"))
    }
}

pub(super) struct Change {
    delta: Delta,
    sessions: Vec<Session>,
    routes: PrefixIndex<usize>,
}

type Reply = tokio::sync::oneshot::Sender<Result<(), Error>>;
pub(super) type Completed = (Result<Change, Error>, Reply);
pub(super) type Work = tokio::task::JoinSet<Completed>;

impl Device {
    fn builder(&self) -> Builder {
        Builder {
            config: self.config.clone(),
            secret: self.secret.clone(),
            limiter: self.limiter.clone(),
            occupied: self.by_index.keys().copied().collect(),
        }
    }

    pub(super) fn initial_sessions(&self, peers: Vec<PeerSettings>) -> io::Result<Vec<Session>> {
        self.builder().prepare_sessions(peers)
    }

    pub(super) fn stage(&self, delta: Delta, reply: Reply, work: &mut Work) {
        let builder = self.builder();
        let kept: Vec<_> = self
            .sessions
            .iter()
            .filter(|s| !delta.remove.contains(&s.public_key))
            .map(|s| s.allowed_ips.clone())
            .collect();
        work.spawn_blocking(move || (builder.build(delta, kept), reply));
    }

    pub(super) fn finish_update(&mut self, done: Result<Completed, tokio::task::JoinError>) {
        match done {
            Ok((result, reply)) => {
                let _ = reply.send(result.and_then(|change| self.commit(change)));
            }
            Err(error) => log::error!("AmneziaWG peer preparation failed: {error}"),
        }
    }

    fn commit(&mut self, staged: Change) -> Result<(), Error> {
        let Change {
            delta,
            sessions,
            routes,
        } = staged;
        if !(delta.valid)() {
            return Err(Error::Stale);
        }
        // Keep the staging order and preserve the live sessions of unchanged peers.
        self.sessions
            .retain(|session| !delta.remove.contains(&session.public_key));
        self.sessions.extend(sessions);
        self.routes = routes;
        self.reindex();
        if let Some(publish) = delta.publish {
            publish();
        }
        Ok(())
    }
}
