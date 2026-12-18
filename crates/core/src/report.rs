use serde::Serialize;
use std::{fs::File, io::Write, path::Path};

/// Write any serializable analysis report as stable, pretty-printed JSON.
pub fn write_json<T: Serialize>(report: &T, path: impl AsRef<Path>) -> std::io::Result<()> {
    let mut file = File::create(path)?;
    serde_json::to_writer_pretty(&mut file, report)?;
    file.write_all(b"\n")
}
