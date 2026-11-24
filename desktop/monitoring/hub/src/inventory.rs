use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use crate::{validate_inventory, Server};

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
