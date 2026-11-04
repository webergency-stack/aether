use std::time::{Instant, Duration};

#[derive(Clone, Debug)]
pub enum ActivityStep {
    /// Animated spinner + status text. No progress bar.
    Spinner { status: String },

    /// Explicit progress bar (0–100) + status text.
    Progress { status: String, percent: u8 },

    /// Terminal state — success or failure icon + message.
    Done { success: bool, message: String },
}

#[derive(Clone, Debug)]
pub struct Activity {
    pub id: String,
    pub action: String,
    pub title: String,
    pub steps: Vec<ActivityStep>,
    pub completed_at: Option<Instant>,
    pub display_duration: Duration,
    pub spinner_frame: usize,
    pub last_tick: Instant,
}

impl Activity {
    pub fn new(id: impl Into<String>, action: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            action: action.into(),
            title: title.into(),
            steps: Vec::new(),
            completed_at: None,
            display_duration: Duration::from_secs(3),
            spinner_frame: 0,
            last_tick: Instant::now(),
        }
    }

    pub fn push_step(&mut self, step: ActivityStep) {
        if let ActivityStep::Progress { .. } = step {
            if let Some(ActivityStep::Progress { status: old_status, percent: old_percent }) = self.steps.last_mut() {
                if let ActivityStep::Progress { status, percent } = step {
                    *old_status = status;
                    *old_percent = percent;
                    return;
                }
            }
        }
        self.steps.push(step);
    }

    pub fn complete(&mut self, message: impl Into<String>) {
        self.push_step(ActivityStep::Done { success: true, message: message.into() });
        self.completed_at = Some(Instant::now());
    }

    pub fn fail(&mut self, message: impl Into<String>) {
        self.push_step(ActivityStep::Done { success: false, message: message.into() });
        self.completed_at = Some(Instant::now());
    }

    pub fn tick(&mut self) {
        if self.completed_at.is_some() {
            return;
        }
        if self.last_tick.elapsed() >= Duration::from_millis(150) {
            self.spinner_frame = (self.spinner_frame + 1) % 6;
            self.last_tick = Instant::now();
        }
    }

    pub fn is_expired(&self) -> bool {
        if let Some(completed) = self.completed_at {
            completed.elapsed() >= self.display_duration
        } else {
            false
        }
    }

    pub fn render_line(&self) -> String {
        let last_step = self.steps.last();
        let frames = ["◜", "◠", "◝", "◞", "◡", "◟"];
        let spinner_char = frames[self.spinner_frame % frames.len()];

        match last_step {
            None => {
                format!("  \x1b[1;36m{}\x1b[0m \x1b[1m{} \"{}\"\x1b[0m", spinner_char, self.action, self.title)
            }
            Some(ActivityStep::Spinner { status }) => {
                format!("  \x1b[1;36m{}\x1b[0m \x1b[1m{} \"{}\"\x1b[0m — {}", spinner_char, self.action, self.title, status)
            }
            Some(ActivityStep::Progress { status, percent }) => {
                let bar_len = 10;
                let ratio = (*percent as f64 / 100.0).min(1.0).max(0.0);
                let filled = (ratio * bar_len as f64).round() as usize;
                let bar = format!(
                    "\x1b[1;36m{}\x1b[90m{}\x1b[0m",
                    "█".repeat(filled),
                    "░".repeat(bar_len - filled)
                );
                format!(
                    "  \x1b[1;35m↓\x1b[0m \x1b[1m{} \"{}\"\x1b[0m — {} [{}] \x1b[1;36m{}%\x1b[0m",
                    self.action, self.title, status, bar, percent
                )
            }
            Some(ActivityStep::Done { success: true, message }) => {
                format!("  \x1b[1;32m✓\x1b[0m \x1b[1m{} \"{}\"\x1b[0m — {}", self.action, self.title, message)
            }
            Some(ActivityStep::Done { success: false, message }) => {
                format!("  \x1b[1;31m✗\x1b[0m \x1b[1m{} \"{}\"\x1b[0m — {}", self.action, self.title, message)
            }
        }
    }
}
