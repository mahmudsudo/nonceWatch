use crate::ScanSummary;
use std::{fs::File,io::Write,path::Path};
pub fn write_json(summary:&ScanSummary,path:impl AsRef<Path>)->std::io::Result<()>{
 let mut f=File::create(path)?;serde_json::to_writer_pretty(&mut f,summary)?;f.write_all(b"\n")
}
