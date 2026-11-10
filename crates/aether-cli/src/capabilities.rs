use crate::client::DaemonClient;
use webergency_stack_core::cli::tui::{
    KeyEvent, ListSection, MouseEvent, SectionedListEditor, validate_ipv4, validate_ipv4_cidr,
};
use webergency_stack_core::codec::{ConfigValue, ToJson, json};

pub struct CapabilitiesEditor {
    pub pod_id: String,
    pub inner: SectionedListEditor,
}

impl CapabilitiesEditor {
    pub fn new(pod_id: String, pod_name: String, content: String) -> Self {
        let json: ConfigValue = json::from_str(&content).unwrap_or(ConfigValue::Null);

        let domains: Vec<String> = if let Some(arr) = json
            .get("allowedDomains")
            .or_else(|| json.get("domains"))
            .and_then(|v| v.as_array())
        {
            arr.iter()
                .map(|v| v.as_str().unwrap_or("").to_string())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            Vec::new()
        };

        let mut ips = Vec::new();
        let mut ranges = Vec::new();
        if let Some(arr) = json
            .get("allowedIPs")
            .or_else(|| json.get("ips"))
            .and_then(|v| v.as_array())
        {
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

        let mut vpn_interface = String::new();
        let mut vpn_allowed_ips = Vec::new();
        if let Some(vpn_val) = json.get("vpn") {
            if let Some(inter) = vpn_val.get("interface").and_then(|v| v.as_str()) {
                vpn_interface = inter.to_string();
            }
            if let Some(arr) = vpn_val
                .get("allowedIps")
                .or_else(|| vpn_val.get("allowedIPs"))
                .and_then(|v| v.as_array())
            {
                vpn_allowed_ips = arr
                    .iter()
                    .map(|v| v.as_str().unwrap_or("").to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }

        let sections = vec![
            ListSection::new(
                " Allowed Domains ",
                "Allowed Domains List:",
                " Add Domain: ",
                domains,
            ),
            ListSection::new(
                " Allowed IPs ",
                "Allowed IP Addresses List:",
                " Add IP Address: ",
                ips,
            ),
            ListSection::new(
                " Allowed Ranges (CIDR) ",
                "Allowed CIDR Subnets List:",
                " Add CIDR Range: ",
                ranges,
            ),
            ListSection::new(
                " VPN Interface Configuration ",
                "Allowed IPs over VPN:",
                " Add VPN Allowed IP: ",
                vpn_allowed_ips,
            )
            .with_header_field(
                "VPN Interface Name",
                "(none - clearing clears VPN)",
                vpn_interface,
            ),
        ];

        let title = format!("Capabilities Manager - {} ({})", pod_name, pod_id);
        Self {
            pod_id,
            inner: SectionedListEditor::new(title, sections),
        }
    }

    fn save_capabilities(ed: &mut SectionedListEditor, pod_id: &str, client: &DaemonClient) {
        let raw_content = match client.fetch_instance_config_raw(pod_id) {
            Ok(c) => c,
            Err(e) => {
                ed.set_status(&format!("Error fetching existing instance config: {}", e));
                return;
            }
        };

        let mut json: ConfigValue = match json::from_str(&raw_content) {
            Ok(j) => j,
            Err(e) => {
                ed.set_status(&format!("Error parsing pod json: {}", e));
                return;
            }
        };

        let domains = ed.sections[0].items.clone();
        let mut merged_ips = ed.sections[1].items.clone();
        merged_ips.extend(ed.sections[2].items.clone());
        let vpn_interface = ed.sections[3].header_field_value.clone();
        let vpn_allowed_ips = ed.sections[3].items.clone();

        if json.get("allowedDomains").is_some() {
            json["allowedDomains"] = domains.to_json();
        }
        json["domains"] = domains.to_json();

        if json.get("allowedIPs").is_some() {
            json["allowedIPs"] = merged_ips.to_json();
        }
        json["ips"] = merged_ips.to_json();

        if !vpn_interface.is_empty() {
            let vpn_obj = webergency_stack_core::json!({
                "interface": vpn_interface,
                "allowedIps": vpn_allowed_ips
            });
            json["vpn"] = vpn_obj;
        } else if let ConfigValue::Object(ref mut obj) = json {
            obj.remove("vpn");
        }

        let updated_text = json::to_string_pretty(&json);
        match client.save_instance_config_raw(pod_id, &updated_text) {
            Ok(true) => {
                ed.is_dirty = false;
                ed.set_status("Capabilities saved successfully.");
            }
            Ok(false) => {
                ed.set_status("Error: Daemon rejected configuration update.");
            }
            Err(e) => {
                ed.set_status(&format!("Error saving capabilities: {}", e));
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent, client: &DaemonClient) -> bool {
        let pod_id = self.pod_id.clone();
        self.inner.handle_key_event(
            key,
            |sec_idx, val, existing| match sec_idx {
                0 => {
                    if existing.iter().any(|s| s == val) {
                        return Err("Error: Domain already exists in list.".to_string());
                    }
                    Ok("Domain added.".to_string())
                }
                1 => {
                    if !validate_ipv4(val) {
                        return Err(
                            "Error: Invalid IPv4 address format (e.g. 1.1.1.1).".to_string()
                        );
                    }
                    if existing.iter().any(|s| s == val) {
                        return Err("Error: IP address already exists.".to_string());
                    }
                    Ok("IP address added.".to_string())
                }
                2 => {
                    if !validate_ipv4_cidr(val) {
                        return Err(
                            "Error: Invalid CIDR subnet format (e.g. 10.0.0.0/8).".to_string()
                        );
                    }
                    if existing.iter().any(|s| s == val) {
                        return Err("Error: Subnet range already exists.".to_string());
                    }
                    Ok("IP subnet range added.".to_string())
                }
                _ => {
                    if !validate_ipv4_cidr(val) && !validate_ipv4(val) {
                        return Err(
                            "Error: Must be a valid IP or CIDR range (e.g. 10.8.0.0/24)."
                                .to_string(),
                        );
                    }
                    if existing.iter().any(|s| s == val) {
                        return Err(
                            "Error: IP/Subnet already exists on VPN allowed IPs list.".to_string()
                        );
                    }
                    Ok("VPN allowed IP added.".to_string())
                }
            },
            |ed| Self::save_capabilities(ed, &pod_id, client),
        )
    }

    pub fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        width: usize,
        height: usize,
        client: &DaemonClient,
    ) -> bool {
        let pod_id = self.pod_id.clone();
        self.inner
            .handle_mouse_event(mouse, width, height, |ed| {
                Self::save_capabilities(ed, &pod_id, client)
            })
    }

    pub fn render(&self, width: usize, height: usize) -> String {
        self.inner.render(width, height)
    }
}
