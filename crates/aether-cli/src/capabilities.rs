use crossterm::event::{KeyEvent, KeyCode, KeyModifiers};
use crate::client::DaemonClient;
use crate::terminal::utils::strip_ansi;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilitySection {
    Domains,
    Ips,
    Ranges,
    Vpn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusedPane {
    SectionList,
    ItemList,
    InputField,
    VpnInterfaceInput,
}

pub struct CapabilitiesEditor {
    pub pod_id: String,
    pub pod_name: String,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub ranges: Vec<String>,
    pub vpn_interface: String,
    pub vpn_allowed_ips: Vec<String>,
    
    // UI state
    pub active_section: CapabilitySection,
    pub focused_pane: FocusedPane,
    pub selected_index: usize,
    pub input_value: String,
    pub is_dirty: bool,
    pub status_message: String,
    pub status_time: Option<std::time::Instant>,
}

impl CapabilitiesEditor {
    pub fn new(pod_id: String, pod_name: String, content: String) -> Self {
        let json: serde_json::Value = serde_json::from_str(&content).unwrap_or(serde_json::Value::Null);
        
        // Parse domains
        let domains = if let Some(arr) = json.get("allowedDomains").or_else(|| json.get("domains")).and_then(|v| v.as_array()) {
            arr.iter().map(|v| v.as_str().unwrap_or("").to_string()).filter(|s| !s.is_empty()).collect()
        } else {
            Vec::new()
        };

        // Parse ips and ranges
        let mut ips = Vec::new();
        let mut ranges = Vec::new();
        if let Some(arr) = json.get("allowedIPs").or_else(|| json.get("ips")).and_then(|v| v.as_array()) {
            for val in arr.iter().map(|v| v.as_str().unwrap_or("").to_string()) {
                if val.is_empty() {
                    continue;
                }
                if val.contains('/') {
                    ranges.push(val);
                } else {
                    ips.push(val);
                }
            }
        }

        // Parse VPN
        let mut vpn_interface = String::new();
        let mut vpn_allowed_ips = Vec::new();
        if let Some(vpn_val) = json.get("vpn") {
            if let Some(inter) = vpn_val.get("interface").and_then(|v| v.as_str()) {
                vpn_interface = inter.to_string();
            }
            if let Some(arr) = vpn_val.get("allowedIps").or_else(|| vpn_val.get("allowedIPs")).and_then(|v| v.as_array()) {
                vpn_allowed_ips = arr.iter().map(|v| v.as_str().unwrap_or("").to_string()).filter(|s| !s.is_empty()).collect();
            }
        }

        Self {
            pod_id,
            pod_name,
            domains,
            ips,
            ranges,
            vpn_interface,
            vpn_allowed_ips,
            active_section: CapabilitySection::Domains,
            focused_pane: FocusedPane::SectionList,
            selected_index: 0,
            input_value: String::new(),
            is_dirty: false,
            status_message: "Tab: Cycle Panes | A: Add Item | Del: Delete Item | Ctrl+O: Save | Ctrl+X: Exit".to_string(),
            status_time: None,
        }
    }

    pub fn set_status(&mut self, msg: &str) {
        self.status_message = msg.to_string();
        self.status_time = Some(std::time::Instant::now());
    }

    fn validate_ip(ip: &str) -> bool {
        // Simple IPv4 checker
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() != 4 {
            return false;
        }
        for part in parts {
            if part.parse::<u8>().is_err() {
                return false;
            }
        }
        true
    }

    fn validate_cidr(cidr: &str) -> bool {
        let parts: Vec<&str> = cidr.split('/').collect();
        if parts.len() != 2 {
            return false;
        }
        if !Self::validate_ip(parts[0]) {
            return false;
        }
        if let Ok(mask) = parts[1].parse::<u8>() {
            if mask <= 32 {
                return true;
            }
        }
        false
    }

    pub fn save(&mut self, client: &DaemonClient) {
        // Fetch raw pod json first to preserve other properties
        let content_res = client.fetch_instance_config_raw(&self.pod_id);
        let raw_content = match content_res {
            Ok(c) => c,
            Err(e) => {
                self.set_status(&format!("Error fetching existing instance config: {}", e));
                return;
            }
        };

        let mut json: serde_json::Value = match serde_json::from_str(&raw_content) {
            Ok(j) => j,
            Err(e) => {
                self.set_status(&format!("Error parsing pod json: {}", e));
                return;
            }
        };

        // Merge ips & ranges
        let mut merged_ips = self.ips.clone();
        merged_ips.extend(self.ranges.clone());

        // Update domains
        if json.get("allowedDomains").is_some() {
            json["allowedDomains"] = serde_json::to_value(&self.domains).unwrap();
        }
        json["domains"] = serde_json::to_value(&self.domains).unwrap();

        // Update ips
        if json.get("allowedIPs").is_some() {
            json["allowedIPs"] = serde_json::to_value(&merged_ips).unwrap();
        }
        json["ips"] = serde_json::to_value(&merged_ips).unwrap();

        // Update VPN
        if !self.vpn_interface.is_empty() {
            let vpn_obj = serde_json::json!({
                "interface": self.vpn_interface,
                "allowedIps": self.vpn_allowed_ips
            });
            json["vpn"] = vpn_obj;
        } else {
            // Remove VPN object if interface is cleared
            if let Some(obj) = json.as_object_mut() {
                obj.remove("vpn");
            }
        }

        // Serialize and save
        let updated_text = match serde_json::to_string_pretty(&json) {
            Ok(t) => t,
            Err(e) => {
                self.set_status(&format!("Error serializing JSON: {}", e));
                return;
            }
        };

        match client.save_instance_config_raw(&self.pod_id, &updated_text) {
            Ok(success) => {
                if success {
                    self.is_dirty = false;
                    self.set_status("Capabilities saved successfully.");
                } else {
                    self.set_status("Error: Daemon rejected configuration update.");
                }
            }
            Err(e) => {
                self.set_status(&format!("Error saving capabilities: {}", e));
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent, client: &DaemonClient) -> bool {
        // Clear status timeout
        if let Some(inst) = self.status_time {
            if inst.elapsed() > std::time::Duration::from_secs(3) {
                self.status_message = "Tab: Cycle Panes | A: Add Item | Del: Delete Item | Ctrl+O: Save | Ctrl+X: Exit".to_string();
                self.status_time = None;
            }
        }

        // Global key intercepts
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('o') | KeyCode::Char('O') | KeyCode::Char('s') | KeyCode::Char('S') => {
                    self.save(client);
                    return false;
                }
                KeyCode::Char('x') | KeyCode::Char('X') => {
                    return true; // Exit capabilities manager
                }
                _ => {}
            }
        }

        if key.code == KeyCode::Esc {
            return true; // Exit capabilities manager
        }

        // Handle keys based on pane focus
        match self.focused_pane {
            FocusedPane::SectionList => {
                match key.code {
                    KeyCode::Up => {
                        match self.active_section {
                            CapabilitySection::Domains => self.active_section = CapabilitySection::Vpn,
                            CapabilitySection::Ips => self.active_section = CapabilitySection::Domains,
                            CapabilitySection::Ranges => self.active_section = CapabilitySection::Ips,
                            CapabilitySection::Vpn => self.active_section = CapabilitySection::Ranges,
                        }
                        self.selected_index = 0;
                    }
                    KeyCode::Down => {
                        match self.active_section {
                            CapabilitySection::Domains => self.active_section = CapabilitySection::Ips,
                            CapabilitySection::Ips => self.active_section = CapabilitySection::Ranges,
                            CapabilitySection::Ranges => self.active_section = CapabilitySection::Vpn,
                            CapabilitySection::Vpn => self.active_section = CapabilitySection::Domains,
                        }
                        self.selected_index = 0;
                    }
                    KeyCode::Right | KeyCode::Tab | KeyCode::Enter => {
                        if self.active_section == CapabilitySection::Vpn {
                            self.focused_pane = FocusedPane::VpnInterfaceInput;
                        } else {
                            self.focused_pane = FocusedPane::ItemList;
                        }
                    }
                    _ => {}
                }
            }
            FocusedPane::ItemList => {
                let items_len = self.get_active_list_len();
                match key.code {
                    KeyCode::Up => {
                        if self.selected_index > 0 {
                            self.selected_index -= 1;
                        } else if items_len > 0 {
                            self.selected_index = items_len - 1;
                        }
                    }
                    KeyCode::Down => {
                        if items_len > 0 {
                            if self.selected_index + 1 < items_len {
                                self.selected_index += 1;
                            } else {
                                self.selected_index = 0;
                            }
                        }
                    }
                    KeyCode::Left => {
                        self.focused_pane = FocusedPane::SectionList;
                    }
                    KeyCode::Tab => {
                        self.focused_pane = FocusedPane::InputField;
                    }
                    KeyCode::Char('a') | KeyCode::Char('A') => {
                        self.focused_pane = FocusedPane::InputField;
                        self.input_value.clear();
                    }
                    KeyCode::Backspace | KeyCode::Delete => {
                        if items_len > 0 && self.selected_index < items_len {
                            self.remove_item_at(self.selected_index);
                            self.is_dirty = true;
                            if self.selected_index >= self.get_active_list_len() && self.selected_index > 0 {
                                self.selected_index -= 1;
                            }
                            self.set_status("Item removed.");
                        }
                    }
                    _ => {}
                }
            }
            FocusedPane::InputField => {
                match key.code {
                    KeyCode::Enter => {
                        let val = self.input_value.trim().to_string();
                        if !val.is_empty() {
                            if self.add_item(val) {
                                self.input_value.clear();
                                self.is_dirty = true;
                            }
                        }
                    }
                    KeyCode::Esc | KeyCode::Tab => {
                        self.focused_pane = FocusedPane::ItemList;
                    }
                    KeyCode::Char(c) => {
                        self.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        self.input_value.pop();
                    }
                    _ => {}
                }
            }
            FocusedPane::VpnInterfaceInput => {
                match key.code {
                    KeyCode::Tab | KeyCode::Enter => {
                        // Switch focus to VPN Allowed IPs list
                        self.focused_pane = FocusedPane::ItemList;
                    }
                    KeyCode::Esc | KeyCode::Left => {
                        self.focused_pane = FocusedPane::SectionList;
                    }
                    KeyCode::Char(c) => {
                        self.vpn_interface.push(c);
                        self.is_dirty = true;
                    }
                    KeyCode::Backspace => {
                        self.vpn_interface.pop();
                        self.is_dirty = true;
                    }
                    _ => {}
                }
            }
        }
        false
    }

    fn get_active_list_len(&self) -> usize {
        match self.active_section {
            CapabilitySection::Domains => self.domains.len(),
            CapabilitySection::Ips => self.ips.len(),
            CapabilitySection::Ranges => self.ranges.len(),
            CapabilitySection::Vpn => self.vpn_allowed_ips.len(),
        }
    }

    fn remove_item_at(&mut self, idx: usize) {
        match self.active_section {
            CapabilitySection::Domains => { self.domains.remove(idx); }
            CapabilitySection::Ips => { self.ips.remove(idx); }
            CapabilitySection::Ranges => { self.ranges.remove(idx); }
            CapabilitySection::Vpn => { self.vpn_allowed_ips.remove(idx); }
        }
    }

    fn add_item(&mut self, val: String) -> bool {
        match self.active_section {
            CapabilitySection::Domains => {
                if self.domains.contains(&val) {
                    self.set_status("Error: Domain already exists in list.");
                    return false;
                }
                self.domains.push(val);
                self.set_status("Domain added.");
                true
            }
            CapabilitySection::Ips => {
                if !Self::validate_ip(&val) {
                    self.set_status("Error: Invalid IPv4 address format (e.g. 1.1.1.1).");
                    return false;
                }
                if self.ips.contains(&val) {
                    self.set_status("Error: IP address already exists.");
                    return false;
                }
                self.ips.push(val);
                self.set_status("IP address added.");
                true
            }
            CapabilitySection::Ranges => {
                if !Self::validate_cidr(&val) {
                    self.set_status("Error: Invalid CIDR subnet format (e.g. 10.0.0.0/8).");
                    return false;
                }
                if self.ranges.contains(&val) {
                    self.set_status("Error: Subnet range already exists.");
                    return false;
                }
                self.ranges.push(val);
                self.set_status("IP subnet range added.");
                true
            }
            CapabilitySection::Vpn => {
                if !Self::validate_cidr(&val) && !Self::validate_ip(&val) {
                    self.set_status("Error: Must be a valid IP or CIDR range (e.g. 10.8.0.0/24).");
                    return false;
                }
                if self.vpn_allowed_ips.contains(&val) {
                    self.set_status("Error: IP/Subnet already exists on VPN allowed IPs list.");
                    return false;
                }
                self.vpn_allowed_ips.push(val);
                self.set_status("VPN allowed IP added.");
                true
            }
        }
    }

    pub fn render(&self, width: usize, height: usize) -> String {
        let mut buffer = String::new();
        let content_height = height.saturating_sub(4); // 2 lines header, 2 lines status/shortcuts

        // Title Header
        let title = format!(
            " Capabilities Manager - {} ({}) {} ",
            self.pod_name,
            self.pod_id,
            if self.is_dirty { "*" } else { "" }
        );
        let header_pad = width.saturating_sub(title.len());
        buffer.push_str(&format!(
            "\x1b[1;37;44m{}{}\x1b[0m\r\n",
            title,
            " ".repeat(header_pad)
        ));

        // Subheader instructions
        let subheader = " Press Tab to navigate panes | a: Add item | Backspace/Del: Remove item ";
        let subheader_pad = width.saturating_sub(subheader.len());
        buffer.push_str(&format!(
            "\x1b[30;47m{}{}\x1b[0m\r\n",
            subheader,
            " ".repeat(subheader_pad)
        ));

        // Layout parameters
        let left_pane_width = 30;
        let right_pane_width = width.saturating_sub(left_pane_width + 3); // 3 for border vertical pipes

        // Compile left panel list strings
        let sections = vec![
            (CapabilitySection::Domains, " Allowed Domains "),
            (CapabilitySection::Ips, " Allowed IPs "),
            (CapabilitySection::Ranges, " Allowed Ranges (CIDR) "),
            (CapabilitySection::Vpn, " VPN Interface Configuration "),
        ];

        // Right panel content lines
        let mut right_lines: Vec<String> = Vec::new();
        if self.active_section == CapabilitySection::Vpn {
            // Draw VPN interface name field
            let is_vpn_field_focused = self.focused_pane == FocusedPane::VpnInterfaceInput;
            let field_color = if is_vpn_field_focused { "\x1b[1;36m" } else { "\x1b[37m" };
            right_lines.push(format!(
                "VPN Interface Name: {}{}\x1b[0m",
                field_color,
                if self.vpn_interface.is_empty() { "(none - clearing clears VPN)" } else { &self.vpn_interface }
            ));
            right_lines.push(String::new());
            right_lines.push("\x1b[1;33mAllowed IPs over VPN:\x1b[0m".to_string());
        } else {
            let section_title = match self.active_section {
                CapabilitySection::Domains => "Allowed Domains List:",
                CapabilitySection::Ips => "Allowed IP Addresses List:",
                CapabilitySection::Ranges => "Allowed CIDR Subnets List:",
                _ => "",
            };
            right_lines.push(format!("\x1b[1;33m{}\x1b[0m", section_title));
        }

        // Add lists of items
        let active_list = match self.active_section {
            CapabilitySection::Domains => &self.domains,
            CapabilitySection::Ips => &self.ips,
            CapabilitySection::Ranges => &self.ranges,
            CapabilitySection::Vpn => &self.vpn_allowed_ips,
        };

        if active_list.is_empty() {
            right_lines.push("  (no items defined)".to_string());
        } else {
            for (idx, item) in active_list.iter().enumerate() {
                let is_selected = self.selected_index == idx && self.focused_pane == FocusedPane::ItemList;
                let item_str = if is_selected {
                    format!(" \x1b[1;37;42m-> {:>3}. {}\x1b[0m", idx + 1, item)
                } else {
                    format!("    {:>3}. {}", idx + 1, item)
                };
                right_lines.push(item_str);
            }
        }

        // Draw side-by-side layout
        for row in 0..content_height {
            // 1. Left Section List Column
            let left_content = if row < sections.len() {
                let (sec_type, label) = &sections[row];
                let is_active = self.active_section == *sec_type;
                let is_focused = self.focused_pane == FocusedPane::SectionList;
                if is_active && is_focused {
                    format!("\x1b[1;30;46m*{:<left_pane_width$}\x1b[0m", label)
                } else if is_active {
                    format!("\x1b[1;37;44m {:<left_pane_width$}\x1b[0m", label)
                } else {
                    format!("  {:<left_pane_width$}", label)
                }
            } else {
                " ".repeat(left_pane_width + 1)
            };
            buffer.push_str(&left_content);

            // Vertical divider pipe
            buffer.push_str(" \x1b[90m│\x1b[0m ");

            // 2. Right Content Column
            // We reserve the last line of the right pane for the text input box
            if row == content_height - 1 {
                if self.focused_pane == FocusedPane::InputField {
                    let prompt = match self.active_section {
                        CapabilitySection::Domains => " Add Domain: ",
                        CapabilitySection::Ips => " Add IP Address: ",
                        CapabilitySection::Ranges => " Add CIDR Range: ",
                        CapabilitySection::Vpn => " Add VPN Allowed IP: ",
                    };
                    let input_content = format!("{}{}\x1b[5m_\x1b[0m", prompt, self.input_value);
                    let vis_len = strip_ansi(&input_content).chars().count();
                    let pad = right_pane_width.saturating_sub(vis_len);
                    buffer.push_str(&format!(
                        "\x1b[1;30;43m{}{}\x1b[0m\r\n",
                        input_content,
                        " ".repeat(pad)
                    ));
                } else {
                    // Help instructions on how to start typing
                    let help_txt = " Press 'A' or Tab to focus input and add entries ";
                    let vis_len = help_txt.chars().count();
                    let pad = right_pane_width.saturating_sub(vis_len);
                    buffer.push_str(&format!(
                        "\x1b[90m{}{}\x1b[0m\r\n",
                        help_txt,
                        " ".repeat(pad)
                    ));
                }
            } else {
                let right_content = if row < right_lines.len() {
                    &right_lines[row]
                } else {
                    ""
                };
                let vis_len = strip_ansi(right_content).chars().count();
                let pad = right_pane_width.saturating_sub(vis_len);
                buffer.push_str(&format!(
                    "{}{}\r\n",
                    right_content,
                    " ".repeat(pad)
                ));
            }
        }

        // Status Row
        let clean_status = strip_ansi(&self.status_message);
        let status_pad = width.saturating_sub(clean_status.chars().count() + 2);
        buffer.push_str(&format!(
            "\x1b[1;37;42m {}\x1b[0m{}\r\n",
            self.status_message,
            " ".repeat(status_pad)
        ));

        // Shortcuts Row
        let shortcuts = " Ctrl+O: Save | Ctrl+X: Exit / Back | Up/Down: Navigate | Tab: Switch Pane ";
        let shortcuts_pad = width.saturating_sub(shortcuts.chars().count());
        buffer.push_str(&format!(
            "\x1b[30;47m{}{}\x1b[0m",
            shortcuts,
            " ".repeat(shortcuts_pad)
        ));

        // Position cursor back to terminal if focused on input fields
        if self.focused_pane == FocusedPane::InputField {
            let cursor_y = 2 + content_height;
            let prompt_len = match self.active_section {
                CapabilitySection::Domains => " Add Domain: ",
                CapabilitySection::Ips => " Add IP Address: ",
                CapabilitySection::Ranges => " Add CIDR Range: ",
                CapabilitySection::Vpn => " Add VPN Allowed IP: ",
            }.chars().count();
            let cursor_x = left_pane_width + 4 + prompt_len + self.input_value.chars().count();
            buffer.push_str(&format!("\x1b[{};{}H\x1b[?25h", cursor_y, cursor_x));
        } else if self.focused_pane == FocusedPane::VpnInterfaceInput {
            let cursor_y = 3; // First row of content in right pane
            let label_len = "VPN Interface Name: ".chars().count();
            let cursor_x = left_pane_width + 4 + label_len + self.vpn_interface.chars().count();
            buffer.push_str(&format!("\x1b[{};{}H\x1b[?25h", cursor_y, cursor_x));
        } else {
            // Hide cursor
            buffer.push_str("\x1b[?25l");
        }

        buffer
    }
}
