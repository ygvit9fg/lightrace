//! A temporary line at the bottom that says what we are waiting for.

use std::io::{IsTerminal, Write};
use std::time::Duration;

/// Fast hops should not make the line flicker.
const DELAY: Duration = Duration::from_millis(150);

#[derive(Default)]
pub struct Status {
    shown: bool,
    frame: usize,
}

impl Status {
    pub fn show(&mut self, ttl: usize, waited: Duration, later_replied: bool) {
        if !std::io::stdout().is_terminal() || waited < DELAY {
            return;
        }
        let spinner = ['|', '/', '-', '\\'][self.frame % 4];
        self.frame += 1;
        let message = match (waited.as_millis() / 600, later_replied) {
            (0, _) => "no reply yet...",
            (_, true) => "silent, but later hops replied: traffic passes",
            (1, false) => "the router may ignore or rate-limit ICMP",
            (_, false) => "or a firewall is dropping the probes",
        };
        let line = format!("{spinner} hop {ttl}: {message}");
        print!("\r{line:<70}");
        let _ = std::io::stdout().flush();
        self.shown = true;
    }

    pub fn clear(&mut self) {
        if self.shown {
            print!("\r{:<70}\r", "");
            self.shown = false;
        }
    }
}
