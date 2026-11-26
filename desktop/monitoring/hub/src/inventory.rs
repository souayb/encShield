use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use crate::{validate_inventory, Server};

pub(super) async fn probe_visible(directory: &Path, probe: &str) -> bool {
    if probe.len() != 32 || !probe.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    tokio::fs::symlink_metadata(directory.join(format!("probe-{probe}")))
        .await
        .is_ok_and(|metadata| metadata.is_file())
}

async fn load(base: &[Server], directory: &Path) -> anyhow::Result<Vec<Server>> {
    let mut rows = base.to_vec();
    let mut files = tokio::fs::read_dir(directory).await?;
    let mut added = Vec::new();
    while let Some(entry) = files.next_entry().await? {
        let path = entry.path();
        let file = entry.file_name();
        let Some(expected) = file
            .to_str()
            .and_then(|name| name.strip_prefix("host-"))
            .and_then(|name| name.strip_suffix(".json"))
        else {
            continue;
        };
        if !entry.file_type().await?.is_file() || entry.metadata().await?.len() > 16_384 {
            continue;
        }
        let row: Server = serde_json::from_slice(&tokio::fs::read(&path).await?)?;
        if row.id != expected {
            continue;
        }
        validate_inventory(std::slice::from_ref(&row))?;
        if let Some(original) = rows.iter_mut().find(|original| original.id == row.id) {
            original.name = row.name;
            original.ssh_host = row.ssh_host;
        } else {
            added.push(row);
        }
    }
    added.sort_by(|first, second| first.id.cmp(&second.id));
    rows.extend(added);
    Ok(rows)
}

pub(super) async fn start(
    base: Vec<Server>,
    directory: Option<PathBuf>,
) -> anyhow::Result<Arc<RwLock<Vec<Server>>>> {
    let Some(directory) = directory else {
        return Ok(Arc::new(RwLock::new(base)));
    };
    let inventory = Arc::new(RwLock::new(load(&base, &directory).await?));
    let shared = inventory.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            match load(&base, &directory).await {
                Ok(snapshot) => *shared.write().expect("inventory lock") = snapshot,
                Err(error) => {
                    tracing::warn!(%error, "Could not reload registered servers; keeping the previous inventory")
                }
            }
        }
    });
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn applies_saved_edits_and_verifies_the_registration_mount() {
        let directory = std::env::temp_dir().join(format!(
            "encshield-inventory-{}-{}",
            std::process::id(),
            crate::unix_now().to_bits()
        ));
        tokio::fs::create_dir(&directory).await.unwrap();
        let base = Server {
            id: "node".into(),
            name: "Original name".into(),
            group: "Lab".into(),
            region: "Local".into(),
            kind: "linux".into(),
            wazuh_agent_name: Some("wazuh-custom".into()),
            ssh_host: None,
        };
        let edited = Server {
            name: "Edited name".into(),
            ssh_host: Some("user@server".into()),
            group: "Managed servers".into(),
            wazuh_agent_name: None,
            ..base.clone()
        };
        let registration = directory.join("host-node.json");
        tokio::fs::write(&registration, serde_json::to_vec(&edited).unwrap())
            .await
            .unwrap();
        let nonce = "0123456789abcdef0123456789abcdef";
        let marker = directory.join(format!("probe-{nonce}"));
        tokio::fs::write(&marker, "").await.unwrap();

        let rows = load(&[base], &directory).await.unwrap();
        assert_eq!(rows[0].name, "Edited name");
        assert_eq!(rows[0].ssh_host.as_deref(), Some("user@server"));
        assert_eq!(rows[0].group, "Lab");
        assert_eq!(rows[0].wazuh_agent_name.as_deref(), Some("wazuh-custom"));
        assert!(probe_visible(&directory, nonce).await);
        assert!(!probe_visible(&directory, "../host-node.json").await);

        tokio::fs::remove_file(marker).await.unwrap();
        assert!(!probe_visible(&directory, nonce).await);
        tokio::fs::remove_file(registration).await.unwrap();
        tokio::fs::remove_dir(directory).await.unwrap();
    }
}
