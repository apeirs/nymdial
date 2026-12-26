//! The file that remembers certificates for trust on first use.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::{Error, Fingerprint};

/// A JSON file `{"host:port": "sha256 fingerprint"}`. Anything unreadable in it is an error, never "no pin yet".
#[derive(Debug, Clone)]
pub struct PinStore {
    path: PathBuf,
}

impl PinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn err(&self, reason: impl ToString) -> Error {
        Error::PinStore { path: self.path.clone(), reason: reason.to_string() }
    }

    fn load(&self) -> Result<BTreeMap<String, String>, Error> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| self.err(format!("not a pin store ({e})"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(self.err(e)),
        }
    }

    /// The pin stored for `server` (`host:port`).
    pub fn get(&self, server: &str) -> Result<Option<Fingerprint>, Error> {
        match self.load()?.get(server) {
            Some(s) => s.parse().map(Some).map_err(|_| self.err(format!("the entry for {server} isn't a fingerprint"))),
            None => Ok(None),
        }
    }

    /// Store the first pin for `server`. An existing different pin is never overwritten.
    pub fn add(&self, server: &str, pin: Fingerprint) -> Result<(), Error> {
        let dir = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let mut name = self.path.file_name().ok_or_else(|| self.err("not a file name"))?.to_os_string();
        std::fs::create_dir_all(dir).map_err(|e| self.err(e))?;
        // One writer at a time: a pin lost to another process's write would be trusted afresh the next time.
        let lock = open(&dir.join({
            let mut n = name.clone();
            n.push(".lock");
            n
        }))
        .and_then(|f| f.lock().map(|()| f))
        .map_err(|e| self.err(format!("can't lock it ({e})")))?;

        let mut pins = self.load()?;
        if let Some(old) = pins.get(server) {
            return match old.parse::<Fingerprint>() {
                Ok(o) if o == pin => Ok(()),
                _ => Err(self.err(format!("already has another pin for {server}"))),
            };
        }
        pins.insert(server.into(), pin.to_string());
        // Write next to it and rename, so a crash can't leave half a file.
        name.push(".tmp");
        let tmp = dir.join(name);
        let written = (|| {
            let mut f = open(&tmp)?;
            f.set_len(0)?;
            f.write_all(serde_json::to_string_pretty(&pins)?.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        })();
        drop(lock);
        written.map_err(|e: std::io::Error| self.err(e))
    }
}

/// Readable by the user only: the file says which servers they use.
fn open(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}
