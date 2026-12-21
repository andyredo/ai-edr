//! Small size-rotating file logger for the `log` facade. Silent services log
//! only here; nothing goes to the console unless `also_stderr` is set.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct FileLogger {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    level: log::LevelFilter,
    also_stderr: bool,
    state: Mutex<Option<(File, u64)>>,
}

impl FileLogger {
    /// Install as the global logger. `keep` rotated files are retained
    /// (`sentinel.log.1` .. `sentinel.log.N`).
    pub fn init(path: &Path, max_bytes: u64, keep: usize, level: log::LevelFilter, also_stderr: bool) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let logger = FileLogger {
            path: path.to_path_buf(),
            max_bytes: max_bytes.max(64 * 1024),
            keep: keep.clamp(1, 20),
            level,
            also_stderr,
            state: Mutex::new(None),
        };
        logger.open()?;
        log::set_boxed_logger(Box::new(logger)).map_err(|e| anyhow::anyhow!("logger already set: {e}"))?;
        log::set_max_level(level);
        Ok(())
    }

    fn open(&self) -> anyhow::Result<()> {
        let f = open_log(&self.path)?;
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = Some((f, len));
        Ok(())
    }

    fn rotate(&self) {
        for i in (1..self.keep).rev() {
            let _ = fs::rename(self.rotated(i), self.rotated(i + 1));
        }
        let _ = fs::rename(&self.path, self.rotated(1));
    }

    fn rotated(&self, i: usize) -> PathBuf {
        let mut s = self.path.as_os_str().to_owned();
        s.push(format!(".{i}"));
        PathBuf::from(s)
    }
}

fn open_log(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o640);
    }
    o.open(path)
}

impl log::Log for FileLogger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= self.level
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!("{} {:<5} {}: {}\n", crate::util::now_rfc3339(), record.level(), record.target(), record.args());
        if self.also_stderr {
            let _ = std::io::stderr().write_all(line.as_bytes());
        }
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let need_rotate = g.as_ref().is_some_and(|(_, n)| *n + line.len() as u64 > self.max_bytes);
        if need_rotate {
            *g = None;
            self.rotate();
            if let Ok(f) = open_log(&self.path) {
                *g = Some((f, 0));
            }
        }
        if let Some((f, n)) = g.as_mut() {
            if f.write_all(line.as_bytes()).is_ok() {
                *n += line.len() as u64;
            }
        }
    }

    fn flush(&self) {
        if let Some((f, _)) = self.state.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            let _ = f.flush();
        }
    }
}
