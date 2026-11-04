use crossterm::event::{KeyEvent, KeyCode, KeyModifiers};
use crate::client::DaemonClient;

pub struct TextEditor {
    pub file_path: String,          // Display name of file (e.g. "aether.yml" or "pod.json")
    pub is_pod_config: bool,        // True if editing pod.json, false if editing daemon config
    pub pod_id: Option<String>,     // The 6-character instance ID if editing pod config
    pub lines: Vec<String>,
    pub cursor_x: usize,
    pub cursor_y: usize,
    pub scroll_y: usize,
    pub scroll_x: usize,
    pub file_type: String,          // "json" or "yaml"
    pub error_message: Option<String>,
    pub error_line: Option<usize>,
    pub is_dirty: bool,
    pub status_message: String,
    pub status_time: Option<std::time::Instant>,
    pub confirm_exit: bool,
    pub original_content: String,
}

impl TextEditor {
    pub fn new(
        file_path: String,
        content: String,
        file_type: String,
        is_pod_config: bool,
        pod_id: Option<String>,
    ) -> Self {
        let mut lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        let original_content = lines.join("\n");
        let mut editor = Self {
            file_path,
            is_pod_config,
            pod_id,
            lines,
            cursor_x: 0,
            cursor_y: 0,
            scroll_y: 0,
            scroll_x: 0,
            file_type,
            error_message: None,
            error_line: None,
            is_dirty: false,
            status_message: "Ctrl+X: Save & Exit".to_string(),
            status_time: None,
            confirm_exit: false,
            original_content,
        };
        editor.validate();
        editor
    }

    pub fn set_status(&mut self, msg: &str) {
        self.status_message = msg.to_string();
        self.status_time = Some(std::time::Instant::now());
    }

    pub fn validate(&mut self) {
        let full_text = self.lines.join("\n");
        if self.file_type == "env" {
            self.error_message = None;
            self.error_line = None;
        } else if self.file_type == "json" {
            match serde_json::from_str::<serde_json::Value>(&full_text) {
                Ok(_) => {
                    self.error_message = None;
                    self.error_line = None;
                }
                Err(e) => {
                    self.error_message = Some(e.to_string());
                    self.error_line = Some(e.line());
                }
            }
        } else {
            // yaml
            match serde_yaml::from_str::<serde_json::Value>(&full_text) {
                Ok(_) => {
                    self.error_message = None;
                    self.error_line = None;
                }
                Err(e) => {
                    self.error_message = Some(e.to_string());
                    if let Some(location) = e.location() {
                        self.error_line = Some(location.line());
                    } else {
                        self.error_line = None;
                    }
                }
            }
        }
    }

    pub fn save(&mut self, client: &DaemonClient) {
        let full_text = self.lines.join("\n");
        self.validate();

        if let Some(ref err) = self.error_message {
            self.set_status(&format!("Error: Cannot save invalid syntax! {}", err));
            return;
        }

        let res = if self.file_type == "env" {
            if let Some(ref id) = self.pod_id {
                client.save_instance_env_raw(id, &full_text)
            } else {
                Err("Missing Instance ID".to_string())
            }
        } else if self.is_pod_config {
            if let Some(ref id) = self.pod_id {
                client.save_instance_config_raw(id, &full_text)
            } else {
                Err("Missing Instance ID".to_string())
            }
        } else {
            client.save_daemon_config_raw(&full_text)
        };

        match res {
            Ok(success) => {
                if success {
                    self.is_dirty = false;
                    self.set_status("File saved successfully.");
                    self.original_content = full_text;
                } else {
                    self.set_status("Error: Failed to save file.");
                }
            }
            Err(e) => {
                self.set_status(&format!("Error saving file: {}", e));
            }
        }
    }

    fn handle_backspace(&mut self) {
        if self.cursor_x > 0 {
            let chars: Vec<char> = self.lines[self.cursor_y].chars().collect();
            let mut new_chars = chars;
            new_chars.remove(self.cursor_x - 1);
            self.lines[self.cursor_y] = new_chars.into_iter().collect();
            self.cursor_x -= 1;
            self.is_dirty = true;
            self.validate();
        } else if self.cursor_y > 0 {
            let previous_line_len = self.lines[self.cursor_y - 1].chars().count();
            let current_line = self.lines.remove(self.cursor_y);
            self.lines[self.cursor_y - 1].push_str(&current_line);
            self.cursor_y -= 1;
            self.cursor_x = previous_line_len;
            self.is_dirty = true;
            self.validate();
        }
    }

    // Returns true if exiting the editor
    pub fn handle_key(&mut self, key: KeyEvent, client: &DaemonClient) -> bool {
        // Clear status message timeout if expired
        if let Some(inst) = self.status_time {
            if inst.elapsed() > std::time::Duration::from_secs(3) {
                self.status_message = "Ctrl+X: Save & Exit".to_string();
                self.status_time = None;
            }
        }

        if self.confirm_exit {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.save(client);
                    return true; // Exit editor
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.confirm_exit = false;
                    self.set_status("Returned to editor.");
                    return false;
                }
                _ => {}
            }
            return false; // Intercept all other keys when confirming exit
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('x') | KeyCode::Char('X') => {
                    let current_content = self.lines.join("\n");
                    if current_content == self.original_content {
                        return true; // Exit editor directly if content is unchanged
                    } else {
                        self.confirm_exit = true;
                        return false; // Show prompt, do not exit yet
                    }
                }
                _ => {}
            }
        }

        match key.code {
            KeyCode::Up => {
                if self.cursor_y > 0 {
                    self.cursor_y -= 1;
                    let line_len = self.lines[self.cursor_y].chars().count();
                    if self.cursor_x > line_len {
                        self.cursor_x = line_len;
                    }
                }
            }
            KeyCode::Down => {
                if self.cursor_y + 1 < self.lines.len() {
                    self.cursor_y += 1;
                    let line_len = self.lines[self.cursor_y].chars().count();
                    if self.cursor_x > line_len {
                        self.cursor_x = line_len;
                    }
                }
            }
            KeyCode::Left => {
                if self.cursor_x > 0 {
                    self.cursor_x -= 1;
                } else if self.cursor_y > 0 {
                    self.cursor_y -= 1;
                    self.cursor_x = self.lines[self.cursor_y].chars().count();
                }
            }
            KeyCode::Right => {
                let current_line_len = self.lines[self.cursor_y].chars().count();
                if self.cursor_x < current_line_len {
                    self.cursor_x += 1;
                } else if self.cursor_y + 1 < self.lines.len() {
                    self.cursor_y += 1;
                    self.cursor_x = 0;
                }
            }
            KeyCode::Home => {
                self.cursor_x = 0;
            }
            KeyCode::End => {
                self.cursor_x = self.lines[self.cursor_y].chars().count();
            }
            KeyCode::PageUp => {
                self.cursor_y = self.cursor_y.saturating_sub(15);
                self.cursor_x = self.cursor_x.min(self.lines[self.cursor_y].chars().count());
            }
            KeyCode::PageDown => {
                self.cursor_y = (self.cursor_y + 15).min(self.lines.len() - 1);
                self.cursor_x = self.cursor_x.min(self.lines[self.cursor_y].chars().count());
            }
            KeyCode::Char(c) => {
                if c == '\x08' || c == '\x7f' {
                    self.handle_backspace();
                } else if c.is_control() {
                    // Ignore control characters
                } else {
                    let chars: Vec<char> = self.lines[self.cursor_y].chars().collect();
                    let mut new_chars = chars;
                    new_chars.insert(self.cursor_x, c);
                    self.lines[self.cursor_y] = new_chars.into_iter().collect();
                    self.cursor_x += 1;
                    self.is_dirty = true;
                    self.validate();
                }
            }
            KeyCode::Enter => {
                let current_line = &self.lines[self.cursor_y];
                let chars: Vec<char> = current_line.chars().collect();
                let left: String = chars[..self.cursor_x].iter().collect();
                let right: String = chars[self.cursor_x..].iter().collect();

                self.lines[self.cursor_y] = left;
                self.lines.insert(self.cursor_y + 1, right);
                self.cursor_y += 1;
                self.cursor_x = 0;
                self.is_dirty = true;
                self.validate();
            }
            KeyCode::Backspace => {
                self.handle_backspace();
            }
            KeyCode::Delete => {
                let current_line_len = self.lines[self.cursor_y].chars().count();
                if self.cursor_x < current_line_len {
                    let chars: Vec<char> = self.lines[self.cursor_y].chars().collect();
                    let mut new_chars = chars;
                    new_chars.remove(self.cursor_x);
                    self.lines[self.cursor_y] = new_chars.into_iter().collect();
                    self.is_dirty = true;
                    self.validate();
                } else if self.cursor_y + 1 < self.lines.len() {
                    let next_line = self.lines.remove(self.cursor_y + 1);
                    self.lines[self.cursor_y].push_str(&next_line);
                    self.is_dirty = true;
                    self.validate();
                }
            }
            _ => {}
        }
        false
    }

    fn highlight_line(&self, line: &str) -> String {
        if self.file_type == "env" {
            self.highlight_env(line)
        } else if self.file_type == "json" {
            self.highlight_json(line)
        } else {
            self.highlight_yaml(line)
        }
    }

    fn highlight_env(&self, line: &str) -> String {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            return format!("\x1b[90m{}\x1b[0m", line); // Gray comment
        }
        if let Some(pos) = line.find('=') {
            let key = &line[..pos];
            let value = &line[pos + 1..];
            format!(
                "\x1b[33m{}\x1b[0m=\x1b[32m{}\x1b[0m",
                key, value
            )
        } else {
            line.to_string()
        }
    }

    fn highlight_json(&self, line: &str) -> String {
        let mut result = String::new();
        let mut chars = line.chars().peekable();
        let mut in_string = false;
        let mut current_token = String::new();

        while let Some(c) = chars.next() {
            if c == '"' && !in_string {
                in_string = true;
                result.push_str("\x1b[32m\""); // String color Green
            } else if c == '"' && in_string {
                in_string = false;
                result.push('"');
                result.push_str("\x1b[0m"); // reset
            } else if in_string {
                result.push(c);
            } else {
                if c == ':' {
                    result.push_str("\x1b[33m:\x1b[0m"); // Colon Yellow
                } else if c.is_ascii_digit() || c == '-' || c == '.' {
                    current_token.push(c);
                    let next_is_digit = chars.peek().map(|&n| n.is_ascii_digit() || n == '.').unwrap_or(false);
                    if !next_is_digit {
                        result.push_str(&format!("\x1b[36m{}\x1b[0m", current_token)); // Cyan number
                        current_token.clear();
                    }
                } else if c.is_alphabetic() {
                    current_token.push(c);
                    let next_is_alpha = chars.peek().map(|&n| n.is_alphabetic()).unwrap_or(false);
                    if !next_is_alpha {
                        if current_token == "true" || current_token == "false" || current_token == "null" {
                            result.push_str(&format!("\x1b[1;36m{}\x1b[22m\x1b[0m", current_token)); // Bold Cyan boolean/null
                        } else {
                            result.push_str(&current_token);
                        }
                        current_token.clear();
                    }
                } else {
                    result.push(c);
                }
            }
        }
        result
    }

    fn highlight_yaml(&self, line: &str) -> String {
        let mut result = String::new();
        if let Some(comment_idx) = line.find('#') {
            let (code, comment) = line.split_at(comment_idx);
            result.push_str(&self.highlight_yaml_code(code));
            result.push_str(&format!("\x1b[90m{}\x1b[0m", comment)); // Gray comment
        } else {
            result.push_str(&self.highlight_yaml_code(line));
        }
        result
    }

    fn highlight_yaml_code(&self, code: &str) -> String {
        let mut result = String::new();
        let mut chars = code.chars().peekable();
        let mut in_string = false;
        let mut string_char = '"';
        let mut current_token = String::new();

        while let Some(c) = chars.next() {
            if (c == '"' || c == '\'') && !in_string {
                in_string = true;
                string_char = c;
                result.push_str("\x1b[32m"); // Green string
                result.push(c);
            } else if in_string && c == string_char {
                in_string = false;
                result.push(c);
                result.push_str("\x1b[0m"); // reset
            } else if in_string {
                result.push(c);
            } else {
                if c == ':' {
                    result.push_str("\x1b[33m:\x1b[0m"); // Yellow key delimiter
                } else if c == '-' && chars.peek().map(|&n| n.is_whitespace()).unwrap_or(false) {
                    result.push_str("\x1b[1;33m-\x1b[22m");
                } else if c.is_ascii_digit() || c == '-' || c == '.' {
                    current_token.push(c);
                    let next_is_digit = chars.peek().map(|&n| n.is_ascii_digit() || n == '.').unwrap_or(false);
                    if !next_is_digit {
                        result.push_str(&format!("\x1b[36m{}\x1b[0m", current_token)); // Cyan number
                        current_token.clear();
                    }
                } else if c.is_alphabetic() {
                    current_token.push(c);
                    let next_is_alpha = chars.peek().map(|&n| n.is_alphabetic()).unwrap_or(false);
                    if !next_is_alpha {
                        if current_token == "true" || current_token == "false" || current_token == "null" || current_token == "yes" || current_token == "no" {
                            result.push_str(&format!("\x1b[1;36m{}\x1b[22m\x1b[0m", current_token));
                        } else {
                            result.push_str(&current_token);
                        }
                        current_token.clear();
                    }
                } else {
                    result.push(c);
                }
            }
        }
        result
    }

    pub fn render(&self, width: usize, height: usize) -> String {
        let mut buffer = String::new();
        let gutter_width = self.lines.len().to_string().len();
        let editor_height = height.saturating_sub(4);
        let editor_width = width.saturating_sub(gutter_width + 2);

        let mut scroll_y = self.scroll_y;
        if self.cursor_y < scroll_y {
            scroll_y = self.cursor_y;
        } else if self.cursor_y >= scroll_y + editor_height {
            scroll_y = self.cursor_y - editor_height + 1;
        }
        let const_scroll_y = scroll_y;

        let mut scroll_x = self.scroll_x;
        if self.cursor_x < scroll_x {
            scroll_x = self.cursor_x;
        } else if self.cursor_x >= scroll_x + editor_width {
            scroll_x = self.cursor_x - editor_width + 1;
        }
        let const_scroll_x = scroll_x;

        let title_line = format!(
            " Aether Config Editor - {} {} ",
            self.file_path,
            if self.is_dirty { "*" } else { "" }
        );
        let header_padding = width.saturating_sub(title_line.len());
        buffer.push_str(&format!(
            "\x1b[1;37;44m{}{}\x1b[0m\r\n",
            title_line,
            " ".repeat(header_padding)
        ));

        let subheader = " Use Arrow keys to navigate. Start typing. Ctrl+X: Save & Exit ";
        let subheader_padding = width.saturating_sub(subheader.len());
        buffer.push_str(&format!(
            "\x1b[30;47m{}{}\x1b[0m\r\n",
            subheader,
            " ".repeat(subheader_padding)
        ));

        for i in 0..editor_height {
            let file_line_idx = const_scroll_y + i;
            if file_line_idx < self.lines.len() {
                let raw_line = &self.lines[file_line_idx];
                let is_error_line = self.error_line.map(|el| el == file_line_idx + 1).unwrap_or(false);
                let line_num_str = if is_error_line {
                    format!("\x1b[37;41m{:>width$}\x1b[0m ", file_line_idx + 1, width = gutter_width)
                } else {
                    format!("\x1b[90m{:>width$}\x1b[0m ", file_line_idx + 1, width = gutter_width)
                };
                buffer.push_str(&line_num_str);

                let highlighted = self.highlight_line(raw_line);
                let visible_chars: String = raw_line
                    .chars()
                    .skip(const_scroll_x)
                    .take(editor_width)
                    .collect();

                if is_error_line {
                    let padding = editor_width.saturating_sub(visible_chars.len());
                    buffer.push_str(&format!(
                        "\x1b[37;41m{}{}\x1b[0m\r\n",
                        visible_chars,
                        " ".repeat(padding)
                    ));
                } else {
                    let mut visible_highlighted = String::new();
                    let mut visible_count = 0;
                    let mut in_ansi = false;
                    for c in highlighted.chars() {
                        if c == '\x1b' {
                            in_ansi = true;
                            visible_highlighted.push(c);
                        } else if in_ansi {
                            visible_highlighted.push(c);
                            if c == 'm' {
                                in_ansi = false;
                            }
                        } else {
                            if visible_count >= const_scroll_x && visible_count < const_scroll_x + editor_width {
                                visible_highlighted.push(c);
                            }
                            visible_count += 1;
                        }
                    }
                    let padding = editor_width.saturating_sub(visible_chars.len());
                    buffer.push_str(&format!(
                        "{}{}\r\n",
                        visible_highlighted,
                        " ".repeat(padding)
                    ));
                }
            } else {
                buffer.push_str(&format!(
                    "{}\r\n",
                    " ".repeat(width)
                ));
            }
        }

        let status_row = if let Some(ref err) = self.error_message {
            format!("\x1b[1;37;41m Syntax Error: {} \x1b[0m", err)
        } else {
            format!("\x1b[30;42m Syntax OK \x1b[0m")
        };
        // Quick utility to strip ANSI codes when calculating pad length
        let mut clean_status_row = String::new();
        let mut in_ansi = false;
        for c in status_row.chars() {
            if c == '\x1b' {
                in_ansi = true;
            } else if in_ansi {
                if c == 'm' {
                    in_ansi = false;
                }
            } else {
                clean_status_row.push(c);
            }
        }
        let status_padding = width.saturating_sub(clean_status_row.len());
        buffer.push_str(&format!(
            "{}{}\r\n",
            status_row,
            " ".repeat(status_padding)
        ));

        let helper_bar = if self.confirm_exit {
            " Save changes and exit? (Yes: Y / No: N) ".to_string()
        } else {
            format!(
                " [Line {}/{} Col {}]  {}",
                self.cursor_y + 1,
                self.lines.len(),
                self.cursor_x + 1,
                self.status_message
            )
        };
        let helper_padding = width.saturating_sub(helper_bar.len());
        buffer.push_str(&format!(
            "\x1b[30;47m{}{}\x1b[0m",
            &helper_bar,
            " ".repeat(helper_padding)
        ));

        let (screen_y, screen_x) = if self.confirm_exit {
            (height, helper_bar.len() + 1)
        } else {
            (3 + (self.cursor_y - const_scroll_y), (gutter_width + 2) + (self.cursor_x - const_scroll_x))
        };
        buffer.push_str(&format!("\x1b[{};{}H\x1b[?25h", screen_y, screen_x));

        buffer
    }
}
