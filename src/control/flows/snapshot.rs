use super::*;

struct Sample {
    entry: Arc<FlowEntry>,
    upload: u64,
    download: u64,
    repeats: UdpRepeatCounts,
    boundaries: TcpWriteBoundaryCounts,
}
impl Sample {
    fn capture(entry: &Arc<FlowEntry>) -> Self {
        let (upload, download, repeats, boundaries) = entry.counters.snapshot();
        Self {
            entry: entry.clone(),
            upload,
            download,
            repeats,
            boundaries,
        }
    }
    fn connection(self) -> ConnectionSnapshot {
        let entry = self.entry;
        ConnectionSnapshot {
            id: entry.id.clone(),
            start: entry.start.clone(),
            metadata: entry.metadata.clone(),
            chains: entry.chains.clone(),
            provider_chains: Vec::new(),
            rule: "BlazeCore",
            rule_payload: entry.rule_payload.clone(),
            upload: self.upload,
            download: self.download,
            blazecore_generation: entry.generation,
            blazecore_auto_selection: entry.auto_selection.clone(),
            blazecore_udp_repeats: self.repeats,
            blazecore_tcp_write_boundaries: self.boundaries,
            notes: entry.notes.as_ref().map(|notes| notes.snapshot()),
        }
    }
}

impl FlowRegistry {
    pub fn snapshot(&self, memory: u64) -> ConnectionsSnapshot {
        let (mut snapshot, entries) = self.state.lock().capture(memory);
        for entry in entries {
            snapshot.upload_total += entry.upload;
            snapshot.download_total += entry.download;
            snapshot.blazecore_udp_repeats.add(entry.repeats);
            snapshot
                .blazecore_tcp_write_boundaries
                .add(entry.boundaries);
            snapshot.connections.push(entry.connection());
        }
        snapshot
    }
}
impl RegistryState {
    fn capture(&mut self, memory: u64) -> (ConnectionsSnapshot, Vec<Sample>) {
        self.snapshot_sequence += 1;
        let snapshot = ConnectionsSnapshot {
            sequence: self.snapshot_sequence,
            upload_total: self.closed_upload,
            download_total: self.closed_download,
            memory,
            connections: Vec::with_capacity(self.entries.len()),
            blazecore_udp_repeats: self.closed_udp_repeats,
            blazecore_tcp_write_boundaries: self.closed_tcp_write_boundaries,
            blazecore_anti_dpi_rejects: self.anti_dpi_rejects,
        };
        let samples = self.entries.values().map(Sample::capture).collect();
        (snapshot, samples)
    }
}
