//! Owned final-egress guard; polling is not a plaintext-leak boundary.
use super::{
    super::command,
    journal::{FenceIdentity, Journal},
};
use crate::config::linux_wireguard::LinuxWireguardPlan;
use serde_json::{Value, json};
use std::io;

mod policy;
mod readback;

use policy::{fence_policy, policy};
use readback::{expected, normalize};
type Indices = std::collections::BTreeMap<String, u32>;

pub(super) struct Filter {
    journal: Journal,
    executable: String,
    table: String,
    policy: Value,
    indices: std::collections::BTreeMap<String, u32>,
    fence_table: String,
    fence_policy: Value,
    fence_identity: FenceIdentity,
}
impl Filter {
    pub(super) fn new(
        journal: Journal,
        plan: &LinuxWireguardPlan,
        fingerprint: [u8; 32],
        indices: std::collections::BTreeMap<String, u32>,
    ) -> io::Result<Self> {
        let suffix: String = fingerprint[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let table = format!("blazecore_native_{suffix}");
        let policy = policy(plan, &table, &indices);
        let fence_table = format!("{table}_fence");
        let fence_policy = fence_policy(plan, &fence_table, &indices);
        let fence_identity = identify_fence(&fence_table, &fence_policy, &indices)?;
        Ok(Self {
            journal,
            executable: command::executable("nft")?,
            table,
            policy,
            indices,
            fence_table,
            fence_policy,
            fence_identity,
        })
    }
    async fn exists(&self, name: &str) -> io::Result<bool> {
        let bytes = command::run(
            self.journal.lease(),
            &self.executable,
            &["-j", "list", "tables"],
            &[],
        )
        .await?;
        let listing: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let entries = listing["nftables"]
            .as_array()
            .ok_or_else(|| io::Error::other("invalid native nft table listing"))?;
        Ok(entries
            .iter()
            .any(|entry| entry["table"]["family"] == "inet" && entry["table"]["name"] == name))
    }
    pub(super) async fn install(&self) -> io::Result<()> {
        if self.exists(&self.table).await? || self.exists(&self.fence_table).await? {
            return Err(io::Error::other(
                "refusing to acquire an existing native nft table",
            ));
        }
        let bytes = command::encode_nft(self.policy.clone())?;
        command::run(
            self.journal.lease(),
            &self.executable,
            &["-c", "-j", "-f", "-"],
            &bytes,
        )
        .await?;
        self.journal
            .arm_filter(&self.indices, &self.fence_identity)?;
        command::nft(self.journal.lease(), &self.executable, self.policy.clone()).await?;
        self.verify().await
    }
    pub(super) async fn verify(&self) -> io::Result<()> {
        if !self.journal.pending_filter()
            || self.journal.pending_fence()
            || !self.journal.fence_matches(&self.fence_identity)
        {
            return Err(io::Error::other("native egress generation is not active"));
        }
        self.verify_table(&self.table, &self.policy).await
    }
    async fn verify_table(&self, name: &str, policy: &Value) -> io::Result<()> {
        let bytes = command::run(
            self.journal.lease(),
            &self.executable,
            &["-j", "list", "table", "inet", name],
            &[],
        )
        .await?;
        let actual: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if normalize(actual, &self.indices)? != expected(policy, &self.indices)? {
            return Err(io::Error::other(
                "native nft guard semantics or identity changed",
            ));
        }
        Ok(())
    }
    /// A separately owned stop table fences data without rewriting foreign additions.
    pub(super) async fn quiesce(&self) -> io::Result<()> {
        if !self.can_quiesce()? {
            return Ok(());
        }
        // Activation durably reserves the exact fence identity/policy/indices. An
        // I/O failure recording this later phase must not prevent the known stop.
        let phase = self.journal.arm_fence();
        if !self.exists(&self.fence_table).await? {
            command::nft(
                self.journal.lease(),
                &self.executable,
                self.fence_policy.clone(),
            )
            .await?;
        }
        self.verify_table(&self.fence_table, &self.fence_policy)
            .await?;
        phase
    }

    fn can_quiesce(&self) -> io::Result<bool> {
        if !self.journal.fence_authorized() {
            if self.journal.pending_filter() || self.journal.pending_fence() {
                return Err(io::Error::other(
                    "native stop policy was not durably authorized before activation",
                ));
            }
            return Ok(false);
        }
        if !self.journal.fence_matches(&self.fence_identity) {
            return Err(io::Error::other(
                "native stop policy differs from its durable table/policy identity",
            ));
        }
        Ok(true)
    }
    pub(super) async fn recover(&self) -> io::Result<()> {
        if !self.journal.pending_filter()
            && !self.journal.pending_fence()
            && !self.journal.fence_authorized()
        {
            return Ok(());
        }
        self.quiesce().await?;
        let commands = self.removal_commands().await?;
        command::nft(
            self.journal.lease(),
            &self.executable,
            json!({"nftables":commands}),
        )
        .await?;
        self.journal.clear_filters()
    }

    async fn removal_commands(&self) -> io::Result<Vec<Value>> {
        let mut commands = Vec::new();
        if self.journal.pending_filter() && self.exists(&self.table).await? {
            self.verify_table(&self.table, &self.policy).await?;
            commands.push(json!({"delete":{"table":{"family":"inet","name":self.table}}}));
        }
        self.verify_table(&self.fence_table, &self.fence_policy)
            .await?;
        commands.push(json!({"delete":{"table":{"family":"inet","name":self.fence_table}}}));
        Ok(commands)
    }
}
fn identify_fence(table: &str, policy: &Value, indices: &Indices) -> io::Result<FenceIdentity> {
    Ok(FenceIdentity {
        table: table.to_owned(),
        policy_fingerprint: aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            &serde_json::to_vec(&expected(policy, indices)?).map_err(io::Error::other)?,
        )
        .as_ref()
        .try_into()
        .unwrap(),
    })
}
#[cfg(test)]
mod tests;
