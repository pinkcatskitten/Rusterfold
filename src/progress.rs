//! A tiny percentage indicator written to stderr.

use std::io::Write;

pub struct Progress {
    label: &'static str,
    total: u64,
    done: u64,
    last_pct: u64,
    enabled: bool,
}

impl Progress {
    pub fn new(label: &'static str, total: u64, enabled: bool) -> Self {
        Self {
            label,
            total,
            done: 0,
            last_pct: u64::MAX,
            enabled,
        }
    }

    pub fn add(&mut self, n: u64) {
        self.done = self.done.saturating_add(n);
        if !self.enabled {
            return;
        }
        let pct = if self.total == 0 {
            100
        } else {
            ((self.done.min(self.total) as u128 * 100) / self.total as u128) as u64
        };
        if pct != self.last_pct {
            self.last_pct = pct;
            eprint!("\r  {}: {:>3}%", self.label, pct);
            let _ = std::io::stderr().flush();
        }
    }

    pub fn finish(&mut self) {
        if self.enabled {
            eprintln!("\r  {}: 100%", self.label);
        }
    }
}
