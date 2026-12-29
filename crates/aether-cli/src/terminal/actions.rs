use crate::terminal::forms::{
    ActiveForm, CreateInstanceForm, EnvEditorForm, OrganizationForm, PortEditorForm, ScaleForm,
    PortVariableField, PortVariablesForm, RegistryForm, SettingsForm,
};
use crate::terminal::{Activity, ActivityStep, TaskResult, TerminalManager};
use std::io::{Write, stdout};
use webergency_stack_core::cli::tui::InputField;
use webergency_stack_core::cli::tui::{
    DisableMouseCapture, EnableMouseCapture, EnterAlternateScreen, LeaveAlternateScreen, cursor,
    disable_raw_mode, enable_raw_mode, execute,
};
use webergency_stack_core::codec::ConfigValue;
use webergency_stack_core::codec::json as json_engine;
use webergency_stack_core::json;

impl TerminalManager {
    pub(crate) fn install_container_tool(&mut self) {
        self.show_status("INSTALLING CONTAINER DEPENDENCIES ON HOST...", 15000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let success = client.send_command("/api/install-container-tool", json!({}));
            let status_msg = if success {
                "CONTAINER DEPENDENCIES INSTALLED SUCCESSFULLY!".to_string()
            } else {
                "FAILED TO INSTALL CONTAINER DEPENDENCIES ON HOST.".to_string()
            };
            let _ = tx.send(TaskResult::QuickActionComplete {
                status_msg,
                duration_ms: 4000,
                refresh: true,
            });
        });
    }

    pub(crate) fn select_use_docker(&mut self) {
        self.show_status("CONFIGURING HOST DAEMON TO USE DOCKER...", 10000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let success =
                client.send_command("/api/configure-runtime", json!({ "runtime": "docker" }));
            if success {
                let _ = tx.send(TaskResult::RuntimeSwitched {
                    runtime: "docker".to_string(),
                });
            } else {
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: "FAILED TO CONFIGURE DAEMON TO USE DOCKER.".to_string(),
                    duration_ms: 4000,
                    refresh: false,
                });
            }
        });
    }

    pub(crate) fn execute_save_registry(&mut self, form: &RegistryForm) {
        if (form.name.value.is_empty() || form.url.value.is_empty()) {
            self.show_status("FAILED: NAME AND URL ARE REQUIRED.", 3000);
            return;
        }
        self.show_status("SAVING NPM REGISTRY TO DAEMON...", 5000);

        let name = form.name.value.trim().to_string();
        let url = form.url.value.trim().to_string();
        let token_opt = if form.token.value.trim().is_empty() {
            None
        } else {
            Some(form.token.value.trim().to_string())
        };
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let success = client.send_command(
                "/api/npm/registry",
                json!({ "name": name, "url": url, "token": token_opt }),
            );
            let status_msg = if success {
                "NPM REGISTRY SAVED SUCCESSFULLY!".to_string()
            } else {
                "FAILED TO SAVE NPM REGISTRY TO DAEMON.".to_string()
            };
            let _ = tx.send(TaskResult::QuickActionComplete {
                status_msg,
                duration_ms: 3500,
                refresh: true,
            });
        });
    }

    pub(crate) fn execute_delete_registry(&mut self, name: &str) {
        self.show_status("DELETING NPM REGISTRY FROM DAEMON...", 5000);
        self.selected_registry_index = 0;
        self.scroll_registry_offset = 0;

        let name_str = name.to_string();
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let success =
                client.send_command("/api/npm/registry/delete", json!({ "name": name_str }));
            let status_msg = if success {
                "NPM REGISTRY DELETED SUCCESSFULLY!".to_string()
            } else {
                "FAILED TO DELETE NPM REGISTRY FROM DAEMON.".to_string()
            };
            let _ = tx.send(TaskResult::QuickActionComplete {
                status_msg,
                duration_ms: 3500,
                refresh: true,
            });
        });
    }

    pub(crate) fn execute_create_instance(&mut self, form: &CreateInstanceForm) {
        let package_val = form.package.value.trim();
        let instance_val = form.instance_name.value.trim();
        if package_val.is_empty() || instance_val.is_empty() {
            self.show_status("FAILED: PACKAGE NAME AND INSTANCE NAME ARE REQUIRED.", 3000);
            return;
        }

        let package = package_val.to_string();
        let instance_name = instance_val.to_string();
        let version_val = form.version.value();
        let version = if version_val.trim().is_empty()
            || version_val == "latest"
            || version_val == "(no versions fetched)"
            || version_val == "(failed to fetch)"
        {
            None
        } else {
            Some(version_val.trim().to_string())
        };

        let act_id = format!("create-{}", instance_name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(
            act_id.clone(),
            "Creating instance",
            format!("{} [{}]", package, instance_name),
        );
        activity.push_step(ActivityStep::Spinner {
            status: "Preparing container sandbox...".to_string(),
        });
        self.activities.push(activity);

        self.show_status("CREATING NEW INSTANCE IN BACKGROUND...", 3000);

        // Spawn background thread
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let package_clone = package.clone();
        let instance_clone = instance_name.clone();
        let version_clone = version.clone();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || {
            match client.create_instance(
                &package_clone,
                &instance_clone,
                version_clone.as_deref(),
                false,
            ) {
                Ok(instance_id) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                        id: act_id_clone,
                        message: "Created successfully".to_string(),
                        result_id: Some(instance_id),
                    });
                }
                Err(err) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                        id: act_id_clone,
                        message: format!("Error: {}", err),
                    });
                }
            }
        });
    }

    pub(crate) fn start_update_instance_preview(&mut self, name: &str, version: &str) {
        if name.is_empty() || version.is_empty() || version == "(failed to fetch)" {
            self.show_status("FAILED: INVALID INSTANCE OR VERSION.", 3000);
            return;
        }
        self.show_status(
            &format!("Checking env migration for v{}...", version),
            3000,
        );
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name.to_string();
        let version_clone = version.to_string();

        std::thread::spawn(move || {
            let resolved = match client.resolve_version(&name_clone, &version_clone) {
                Ok(v) => v,
                Err(err) => {
                    let _ = tx.send(crate::terminal::TaskResult::UpdatePreviewFailed {
                        instance_id: name_clone,
                        error: err,
                    });
                    return;
                }
            };
            match client.get_migration_preview(&name_clone, &resolved) {
                Ok(preview) => {
                    let _ = tx.send(crate::terminal::TaskResult::UpdatePreviewLoaded {
                        instance_id: name_clone,
                        target_version: resolved,
                        preview,
                    });
                }
                Err(err) => {
                    let _ = tx.send(crate::terminal::TaskResult::UpdatePreviewFailed {
                        instance_id: name_clone,
                        error: err,
                    });
                }
            }
        });
    }

    pub(crate) fn execute_update_instance(&mut self, name: &str, version: &str) {
        self.execute_update_instance_reconciled(name, version, None, None, false, None);
    }

    pub(crate) fn execute_update_instance_reconciled(
        &mut self,
        name: &str,
        version: &str,
        variables: Option<std::collections::HashMap<String, String>>,
        remove_variables: Option<Vec<String>>,
        prune_obsolete: bool,
        ports: Option<std::collections::HashMap<String, String>>,
    ) {
        if name.is_empty() || version.is_empty() || version == "(failed to fetch)" {
            self.show_status("FAILED: INVALID INSTANCE OR VERSION.", 3000);
            return;
        }

        let act_id = format!("update-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(
            act_id.clone(),
            "Blue-Green Rolling Update",
            self.format_instance_display_name(name),
        );
        activity.push_step(ActivityStep::Spinner {
            status: format!("Rolling update to version {} (zero downtime)...", version),
        });
        self.activities.push(activity);

        if let Some(instance) = self.instances.iter_mut().find(|p| p.id == name) {
            instance.status = "UPDATING".to_string();
        }

        self.show_status("ROLLING UPDATE IN PROGRESS (ZERO DOWNTIME)...", 3000);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name.to_string();
        let version_clone = version.to_string();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || {
            match client.update_instance_with_env_options(
                &name_clone,
                &version_clone,
                variables,
                remove_variables,
                prune_obsolete,
                ports,
                |_| {},
            ) {
                Ok(_) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                        id: act_id_clone,
                        message: format!("Updated to v{} (Zero Downtime)", version_clone),
                        result_id: None,
                    });
                }
                Err(err) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                        id: act_id_clone,
                        message: format!("Error: {}", err),
                    });
                }
            }
        });
    }

    pub(crate) fn execute_save_env_editor(&mut self, form: &EnvEditorForm) {
        let inst_id = form.instance_id.clone();
        let raw_env = form.to_raw_env();
        let do_restart = form.should_restart();
        self.show_status("SAVING .ENV CONFIGURATION...", 3000);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || match client.save_instance_env_raw(&inst_id, &raw_env) {
            Ok(_) => {
                if do_restart {
                    match client.restart_instance(&inst_id, Some("blue-green")) {
                        Ok(()) => {
                            let _ = tx.send(TaskResult::QuickActionComplete {
                                status_msg: ".ENV SAVED & BLUE-GREEN RESTARTED".to_string(),
                                duration_ms: 4000,
                                refresh: true,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(TaskResult::QuickActionComplete {
                                status_msg: format!(".env saved, restart failed: {}", e),
                                duration_ms: 5000,
                                refresh: true,
                            });
                        }
                    }
                } else {
                    let _ = tx.send(TaskResult::QuickActionComplete {
                        status_msg: ".ENV SAVED (RESTART TO APPLY)".to_string(),
                        duration_ms: 4000,
                        refresh: true,
                    });
                }
            }
            Err(err) => {
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: format!("Error saving .env: {}", err),
                    duration_ms: 4000,
                    refresh: false,
                });
            }
        });
    }

    pub(crate) fn execute_scale_instance(&mut self, form: &ScaleForm) {
        let inst_id = form.instance_id.clone();
        let count = form.selected_count();
        let mode = form.selected_mode().to_string();
        let port_step = form.selected_port_step();
        let hash = form.selected_hash().to_string();
        let strategy = form.selected_strategy().to_string();
        let max_surge = form.selected_max_surge();
        self.show_status(
            &format!("SCALING '{}' TO {}x {}...", inst_id, count, mode),
            4000,
        );
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let res = client.scale_instance_with_progress(
                &inst_id,
                count,
                Some(&mode),
                Some(port_step),
                Some(&hash),
                Some(&strategy),
                Some(max_surge),
                |_| {},
            );
            match res {
                Ok(()) => {
                    let _ = tx.send(TaskResult::QuickActionComplete {
                        status_msg: format!(
                            "SCALED '{}' TO {}x {} (hash: {}, strategy: {})",
                            inst_id, count, mode, hash, strategy
                        ),
                        duration_ms: 4000,
                        refresh: true,
                    });
                }
                Err(err) => {
                    let _ = tx.send(TaskResult::QuickActionComplete {
                        status_msg: format!("Scale failed: {}", err),
                        duration_ms: 5000,
                        refresh: true,
                    });
                }
            }
        });
    }

    pub(crate) fn execute_save_port_editor(&mut self, form: &PortEditorForm) {
        let inst_id = form.instance_id.clone();
        let ports = form.to_ports_map();
        self.show_status("UPDATING PORT BINDINGS LIVE...", 3000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || match client.save_instance_ports(&inst_id, &ports) {
            Ok(_) => {
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: "PORTS UPDATED LIVE (ZERO RESTART)".to_string(),
                    duration_ms: 3500,
                    refresh: true,
                });
            }
            Err(err) => {
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: format!("Error updating ports: {}", err),
                    duration_ms: 4000,
                    refresh: false,
                });
            }
        });
    }

    pub(crate) fn execute_remove_instance(&mut self, name: &str) {
        if name.is_empty() {
            return;
        }

        let act_id = format!("remove-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(
            act_id.clone(),
            "Removing instance",
            self.format_instance_display_name(name),
        );
        activity.push_step(ActivityStep::Spinner {
            status: "Stopping and removing container...".to_string(),
        });
        self.activities.push(activity);

        self.show_status("REMOVING INSTANCE IN BACKGROUND...", 3000);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name.to_string();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || match client.remove_instance(&name_clone) {
            Ok(_) => {
                let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                    id: act_id_clone,
                    message: "Removed successfully".to_string(),
                    result_id: None,
                });
            }
            Err(err) => {
                let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                    id: act_id_clone,
                    message: format!("Error: {}", err),
                });
            }
        });
    }

    pub(crate) fn execute_clear_certificate(&mut self, name: &str) {
        if name.is_empty() {
            return;
        }

        let act_id = format!("clear-cert-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(act_id.clone(), "Clearing certificate", name.to_string());
        activity.push_step(ActivityStep::Spinner {
            status: "Deleting certificate...".to_string(),
        });
        self.activities.push(activity);

        self.show_status("CLEARING CERTIFICATE IN BACKGROUND...", 3000);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name.to_string();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || match client.clear_certificate(&name_clone) {
            Ok(_) => {
                let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                    id: act_id_clone,
                    message: "Certificate cleared successfully".to_string(),
                    result_id: None,
                });
            }
            Err(err) => {
                let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                    id: act_id_clone,
                    message: err,
                });
            }
        });
    }

    pub(crate) fn fetch_package_versions_for_form(&mut self) {
        let package = if let Some(ActiveForm::CreateInstance(ref form)) = self.active_form {
            form.package.value.trim().to_string()
        } else {
            return;
        };

        if package.is_empty() {
            return;
        }

        self.show_status("FETCHING PACKAGE VERSIONS FROM REGISTRY...", 10000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let versions = match client.npm_view(&package) {
                Ok(data) => extract_sorted_versions_from_npm_view(&data),
                Err(_) => vec!["latest".to_string(), "(failed to fetch)".to_string()],
            };
            let _ = tx.send(TaskResult::PackageVersionsForCreate { package, versions });
        });
    }

    pub(crate) fn fetch_package_versions_for_update(&mut self, package: &str) {
        if package.is_empty() {
            return;
        }

        self.show_status("FETCHING PACKAGE VERSIONS FOR UPDATE...", 10000);
        let pkg = package.to_string();
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let versions = match client.npm_view(&pkg) {
                Ok(data) => extract_sorted_versions_from_npm_view(&data),
                Err(_) => vec!["latest".to_string(), "(failed to fetch)".to_string()],
            };
            let _ = tx.send(TaskResult::PackageVersionsForUpdate {
                instance_id: pkg,
                versions,
            });
        });
    }

    pub(crate) fn execute_save_organization(&mut self, form: &OrganizationForm) {
        let registry_val = form.registry_name.value().trim().to_string();
        let scope_clean = form
            .scope
            .value
            .trim()
            .strip_prefix('@')
            .unwrap_or(form.scope.value.trim())
            .trim()
            .to_string();
        if (scope_clean.is_empty() || registry_val.is_empty()) {
            self.show_status("FAILED: SCOPE NAME AND TARGET REGISTRY ARE REQUIRED.", 3000);
            return;
        }
        self.show_status("SAVING ORGANIZATION SCOPE TO DAEMON...", 5000);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let success = client.send_command(
                "/api/npm/organization",
                json!({ "scope": scope_clean, "registry": registry_val }),
            );
            let status_msg = if success {
                "ORGANIZATION SCOPE SAVED SUCCESSFULLY!".to_string()
            } else {
                "FAILED TO SAVE ORGANIZATION SCOPE TO DAEMON.".to_string()
            };
            let _ = tx.send(TaskResult::QuickActionComplete {
                status_msg,
                duration_ms: 3500,
                refresh: true,
            });
        });
    }

    pub(crate) fn execute_delete_organization(&mut self, scope: &str) {
        self.show_status("DELETING ORGANIZATION SCOPE FROM DAEMON...", 5000);
        self.selected_org_index = 0;
        self.scroll_org_offset = 0;

        let scope_str = scope.to_string();
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let success = client.send_command(
                "/api/npm/organization/delete",
                json!({ "scope": scope_str }),
            );
            let status_msg = if success {
                "ORGANIZATION SCOPE DELETED SUCCESSFULLY!".to_string()
            } else {
                "FAILED TO DELETE ORGANIZATION SCOPE FROM DAEMON.".to_string()
            };
            let _ = tx.send(TaskResult::QuickActionComplete {
                status_msg,
                duration_ms: 3500,
                refresh: true,
            });
        });
    }

    pub(crate) fn execute_save_config(&mut self, form: &SettingsForm) {
        let runtime_val = form.runtime.value().trim().to_string();
        if (runtime_val.is_empty()
            || form.api_bind.value.is_empty()
            || form.instances_path.value.is_empty())
        {
            self.show_status(
                "FAILED: RUNTIME, API BIND, AND INSTANCES PATH ARE REQUIRED.",
                3000,
            );
            return;
        }

        let cpu_limit: Option<f64> = if form.cpu_limit.value.trim().is_empty()
            || form.cpu_limit.value.to_lowercase() == "none"
        {
            None
        } else {
            match form.cpu_limit.value.trim().parse::<f64>() {
                Ok(val) => Some(val),
                Err(_) => {
                    self.show_status(
                        "FAILED: INVALID CPU LIMIT (MUST BE A NUMBER OR EMPTY).",
                        3000,
                    );
                    return;
                }
            }
        };

        let memory_limit: Option<String> = if form.memory_limit.value.trim().is_empty()
            || form.memory_limit.value.to_lowercase() == "none"
        {
            None
        } else {
            Some(form.memory_limit.value.trim().to_string())
        };

        self.show_status("SAVING DAEMON CONFIGURATION...", 5000);

        let api_bind = form.api_bind.value.trim().to_string();
        let instances_path = form.instances_path.value.trim().to_string();
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let success = client.send_command(
                "/api/config",
                json!({
                    "runtime": runtime_val,
                    "api_bind": api_bind,
                    "instances_path": instances_path,
                    "cpu_limit": cpu_limit,
                    "memory_limit": memory_limit
                }),
            );
            let status_msg = if success {
                "DAEMON CONFIGURATION SAVED SUCCESSFULLY!".to_string()
            } else {
                "FAILED TO SAVE CONFIGURATION TO DAEMON.".to_string()
            };
            let _ = tx.send(TaskResult::QuickActionComplete {
                status_msg,
                duration_ms: 3500,
                refresh: true,
            });
        });
    }

    pub(crate) fn execute_system_command(&mut self, cmd: String) {
        let _ = disable_raw_mode();
        let _ = execute!(
            stdout(),
            LeaveAlternateScreen,
            cursor::Show,
            DisableMouseCapture
        );

        println!(
            "\r\n\x1b[1;36m>>> Executing Host System Command: {}\x1b[0m\r\n",
            cmd
        );

        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .status();

        println!("\r\n");
        match (status) {
            Ok(s) if s.success() => {
                println!("\x1b[1;32m>>> Command completed successfully!\x1b[0m\r\n");
            }
            Ok(s) => {
                println!(
                    "\x1b[1;31m>>> Command failed with exit status: {}\x1b[0m\r\n",
                    s
                );
            }
            Err(err) => {
                println!(
                    "\x1b[1;31m>>> Failed to execute command: {}\x1b[0m\r\n",
                    err
                );
            }
        }

        print!("Press ENTER to return to Aether Monitor...");
        let _ = stdout().flush();
        let mut input = String::new();
        let _ = std::io::stdin().read_line(&mut input);

        let _ = enable_raw_mode();
        let _ = execute!(
            stdout(),
            EnterAlternateScreen,
            cursor::Hide,
            EnableMouseCapture
        );
        self.diff_engine.invalidate();
    }

    pub(crate) fn execute_start_instance(&mut self, name: &str) {
        let name_str = name.to_string();
        let mut image = String::new();
        let mut command = Vec::new();
        if let Some(instance) = self.instances.iter().find(|p| p.id == name_str) {
            image = instance.image.clone();
            command = instance.command.clone();
        }
        self.execute_start_instance_with_approvals(&name_str, &image, &command, None);
    }

    pub(crate) fn execute_start_instance_with_approvals(
        &mut self,
        name: &str,
        image: &str,
        command: &[String],
        approvals: Option<std::collections::HashMap<String, bool>>,
    ) {
        let name_str = name.to_string();
        let act_id = format!("start-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(
            act_id.clone(),
            "Starting instance",
            self.format_instance_display_name(&name_str),
        );
        activity.push_step(ActivityStep::Spinner {
            status: "Starting container...".to_string(),
        });
        self.activities.push(activity);

        if let Some(instance) = self.instances.iter_mut().find(|p| p.id == name_str) {
            instance.status = "STARTING".to_string();
        }

        self.show_status(
            &format!(
                "STARTING INSTANCE \"{}\" IN BACKGROUND...",
                self.format_instance_display_name(name)
            ),
            3000,
        );

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name_str.clone();
        let act_id_clone = act_id.clone();
        let image_clone = image.to_string();
        let command_clone = command.to_vec();

        std::thread::spawn(
            move || match client.start_instance(&name_clone, approvals) {
                Ok(response) => {
                    let success = response
                        .get("success")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if success {
                        let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                            id: act_id_clone,
                            message: "Started successfully".to_string(),
                            result_id: None,
                        });
                    } else if response
                        .get("certCheckFailed")
                        .or_else(|| response.get("cert_check_failed"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        let missing_domains: Vec<String> = response
                            .get("missingDomains")
                            .or_else(|| response.get("missing_domains"))
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|d| d.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default();

                        let _ = tx.send(crate::terminal::TaskResult::CertCheckRequired {
                            id: act_id_clone,
                            name: name_clone,
                            image: image_clone,
                            command: command_clone,
                            missing_domains,
                        });
                    } else {
                        let error = response
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Failed to start");
                        let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                            id: act_id_clone,
                            message: error.to_string(),
                        });
                    }
                }
                Err(err) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                        id: act_id_clone,
                        message: err.to_string(),
                    });
                }
            },
        );
    }

    pub(crate) fn execute_stop_instance(&mut self, name: &str, pid: Option<u32>) {
        let name_str = name.to_string();
        let act_id = format!("stop-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(
            act_id.clone(),
            "Stopping instance",
            self.format_instance_display_name(&name_str),
        );
        activity.push_step(ActivityStep::Spinner {
            status: "Stopping container...".to_string(),
        });
        self.activities.push(activity);

        if let Some(instance) = self.instances.iter_mut().find(|p| p.id == name_str) {
            instance.status = "STOPPING".to_string();
        }

        self.show_status(
            &format!(
                "STOPPING INSTANCE \"{}\" IN BACKGROUND...",
                self.format_instance_display_name(name)
            ),
            3000,
        );

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let act_id_clone = act_id.clone();
        let name_clone = name_str.clone();

        std::thread::spawn(move || {
            let pid_val = pid.unwrap_or(0);
            let success = client.send_command(
                "/api/stop",
                json!({
                    "pid": pid_val,
                    "id": name_clone,
                    "instanceId": name_clone,
                    "instance_id": name_clone
                }),
            );

            if success {
                let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                    id: act_id_clone,
                    message: "Stopped successfully".to_string(),
                    result_id: None,
                });
            } else {
                let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                    id: act_id_clone,
                    message: "Failed to stop".to_string(),
                });
            }
        });
    }

    pub(crate) fn execute_restart_instance(&mut self, name: &str, _pid: Option<u32>) {
        let name_str = name.to_string();
        let act_id = format!("restart-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(
            act_id.clone(),
            "Restarting instance",
            self.format_instance_display_name(&name_str),
        );
        activity.push_step(ActivityStep::Spinner {
            status: "Restarting container...".to_string(),
        });
        self.activities.push(activity);

        if let Some(instance) = self.instances.iter_mut().find(|p| p.id == name_str) {
            instance.status = "RESTARTING".to_string();
        }

        self.show_status(
            &format!(
                "RESTARTING INSTANCE \"{}\" IN BACKGROUND...",
                self.format_instance_display_name(name)
            ),
            3000,
        );

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name_str.clone();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || match client.restart_instance(&name_clone, None) {
            Ok(()) => {
                let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                    id: act_id_clone,
                    message: "Restarted successfully".to_string(),
                    result_id: None,
                });
            }
            Err(e) => {
                let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                    id: act_id_clone,
                    message: format!("Failed to restart: {}", e),
                });
            }
        });
    }

    pub fn tick_activities(&mut self) {
        for act in &mut self.activities {
            act.tick();
        }
        self.activities.retain(|act| !act.is_expired());
    }

    pub fn has_active_activities(&self) -> bool {
        self.activities.iter().any(|act| act.completed_at.is_none())
    }

    pub(crate) fn check_port_variables_and_continue(&mut self, instance_id: &str) {
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let inst_id = instance_id.to_string();

        std::thread::spawn(move || {
            if let Ok(raw_json) = client.fetch_instance_config_raw(&inst_id)
                && let Ok(json) = json_engine::from_str::<ConfigValue>(&raw_json)
            {
                let mut variables = Vec::new();
                if let Some(vars) = json.get("variables").and_then(|v| v.as_object()) {
                    for (k, v) in vars {
                        if let Some(val) = v.as_str()
                            && val.is_empty()
                        {
                            variables.push(PortVariableField {
                                label: k.clone(),
                                original_key: k.clone(),
                                original_val: String::new(),
                                field: InputField::new(String::new()),
                                error: None,
                            });
                        }
                    }
                }

                if !variables.is_empty() {
                    let _ = tx.send(crate::terminal::TaskResult::OpenPortVariablesForm(
                        PortVariablesForm {
                            instance_id: inst_id,
                            variables,
                            active_index: 0,
                            raw_config_json: raw_json,
                        },
                    ));
                }
            }
        });
    }

    pub(crate) fn continue_to_env_editor(&mut self, instance_id: &str) {
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let inst_id = instance_id.to_string();

        std::thread::spawn(move || {
            if let Ok(example_content) = client.fetch_instance_env_example_raw(&inst_id) {
                let editor = crate::editor::TextEditor::new(
                    ".env".to_string(),
                    example_content,
                    "env".to_string(),
                    true,
                    Some(inst_id),
                );
                let _ = tx.send(crate::terminal::TaskResult::OpenTextEditor(editor));
            }
        });
    }

    pub(crate) fn submit_port_variables(&mut self, form: PortVariablesForm) {
        let instance_id = form.instance_id.clone();
        if let Ok(mut json) = json_engine::from_str::<ConfigValue>(&form.raw_config_json) {
            if let Some(ConfigValue::Object(vars)) = json.get_mut("variables") {
                for var in &form.variables {
                    vars.insert(
                        var.original_key.clone(),
                        ConfigValue::String(var.field.value.trim().to_string()),
                    );
                }
            }
            let updated_text = json_engine::to_string_pretty(&json);
            self.show_status("SAVING VARIABLES & GENERATING CERTIFICATES...", 5000);

            let act_id = format!("generate-certs-{}", instance_id);
            self.activities.retain(|act| act.id != act_id);

            let mut activity = Activity::new(
                act_id.clone(),
                "Generating SSL certs",
                self.format_instance_display_name(&instance_id),
            );
            activity.push_step(ActivityStep::Spinner {
                status: "Saving variables & generating certificates...".to_string(),
            });
            self.activities.push(activity);

            let client = self.client.clone();
            let tx = self.task_tx.clone();
            let instance_id_clone = instance_id.clone();
            let act_id_clone = act_id.clone();

            std::thread::spawn(move || {
                match client.save_instance_config_raw(&instance_id_clone, &updated_text) {
                    Ok(true) => {
                        let cert_ok = client.send_command(
                            "/api/instance/generate-certs",
                            webergency_stack_core::json!({ "id": instance_id_clone }),
                        );
                        if cert_ok {
                            let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                                id: act_id_clone,
                                message: "Certificates generated successfully".to_string(),
                                result_id: Some(instance_id_clone),
                            });
                        } else {
                            let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                                id: act_id_clone,
                                message: "Certificate generation failed".to_string(),
                            });
                        }
                    }
                    Ok(false) => {
                        let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                            id: act_id_clone,
                            message: "Daemon rejected config update".to_string(),
                        });
                    }
                    Err(e) => {
                        let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                            id: act_id_clone,
                            message: format!("Error saving config: {}", e),
                        });
                    }
                }
            });
        }
    }

    pub(crate) fn execute_backup_instance(&mut self, instance_id: &str) {
        self.show_status("CREATING INSTANCE BACKUP...", 5000);
        let act_id = format!("backup-{}", instance_id);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(
            act_id.clone(),
            "Creating Backup",
            self.format_instance_display_name(instance_id),
        );
        activity.push_step(ActivityStep::Spinner {
            status: "Packaging configuration and volumes...".to_string(),
        });
        self.activities.push(activity);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let inst_id = instance_id.to_string();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || match client.create_backup(&inst_id, None) {
            Ok((path, secrets_omitted)) => {
                let message = if secrets_omitted {
                    format!(
                        "Backup created: {} (secrets omitted; pass a passphrase to include them)",
                        path
                    )
                } else {
                    format!("Backup created: {}", path)
                };
                let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                    id: act_id_clone,
                    message,
                    result_id: None,
                });
            }
            Err(e) => {
                let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                    id: act_id_clone,
                    message: format!("Backup failed: {}", e),
                });
            }
        });
    }

    pub(crate) fn refresh_platform_active_tab(&mut self) {
        let tab = self.platform.active_tab;
        self.platform.loading = true;
        self.platform.last_error = None;
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            use crate::terminal::views::platform::{
                PlatformDataPayload, parse_jobs_json, parse_receipts_json, parse_runtimes_json,
                parse_schedules_json, parse_usage_json,
            };
            let result = match tab {
                crate::terminal::views::platform::PlatformTab::Runtimes => client
                    .get_runtime_status()
                    .map(|v| PlatformDataPayload::Runtimes(parse_runtimes_json(&v))),
                crate::terminal::views::platform::PlatformTab::Tasks => client
                    .list_tasks()
                    .map(PlatformDataPayload::Tasks),
                crate::terminal::views::platform::PlatformTab::Jobs => client
                    .list_jobs(None)
                    .map(|v| PlatformDataPayload::Jobs(parse_jobs_json(&v))),
                crate::terminal::views::platform::PlatformTab::Schedules => client
                    .list_schedules()
                    .map(|v| PlatformDataPayload::Schedules(parse_schedules_json(&v))),
                crate::terminal::views::platform::PlatformTab::Usage => {
                    match client.get_usage(None) {
                        Ok(usage_val) => {
                            let (quota, summaries) = parse_usage_json(&usage_val);
                            let receipts = client
                                .get_receipts(None, Some(50))
                                .map(|v| parse_receipts_json(&v))
                                .unwrap_or_default();
                            Ok(PlatformDataPayload::Usage {
                                quota,
                                summaries,
                                receipts,
                            })
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            match result {
                Ok(payload) => {
                    let _ = tx.send(TaskResult::PlatformDataLoaded(payload));
                }
                Err(err) => {
                    let _ = tx.send(TaskResult::PlatformLoadError(err));
                }
            }
        });
    }

    pub(crate) fn execute_platform_install_runtime(&mut self, isolation: &str) {
        let iso = isolation.to_string();
        self.platform.loading = true;
        self.show_status(&format!("INSTALLING RUNTIME '{}'...", iso), 15000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            match client.install_runtime(&iso) {
                Ok(_) => {
                    if let Ok(v) = client.get_runtime_status() {
                        let rows = crate::terminal::views::platform::parse_runtimes_json(&v);
                        let _ = tx.send(TaskResult::PlatformDataLoaded(
                            crate::terminal::views::platform::PlatformDataPayload::Runtimes(rows),
                        ));
                    }
                    let _ = tx.send(TaskResult::QuickActionComplete {
                        status_msg: format!("RUNTIME '{}' INSTALLED", iso),
                        duration_ms: 4000,
                        refresh: false,
                    });
                }
                Err(e) => {
                    let _ = tx.send(TaskResult::PlatformLoadError(format!(
                        "Install '{}' failed: {}",
                        iso, e
                    )));
                }
            }
        });
    }

    pub(crate) fn execute_platform_doctor(&mut self) {
        self.platform.loading = true;
        self.show_status("RUNNING DOCTOR PREFLIGHT...", 5000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            use crate::terminal::views::platform::{PlatformDataPayload, parse_doctor_json};
            let report = match client.run_doctor() {
                Ok(v) => parse_doctor_json(&v, "daemon"),
                Err(err) => {
                    if crate::is_doctor_auth_error(&err) {
                        let _ = tx.send(TaskResult::PlatformLoadError(format!(
                            "Doctor failed: {}",
                            err
                        )));
                        return;
                    }
                    use webergency_stack_core::codec::ToJson;
                    let local_val = aether_common::system::doctor::run_doctor().to_json();
                    parse_doctor_json(&local_val, "local")
                }
            };
            let overall = report.overall.to_uppercase();
            let _ = tx.send(TaskResult::PlatformDataLoaded(PlatformDataPayload::Doctor(
                report,
            )));
            let _ = tx.send(TaskResult::QuickActionComplete {
                status_msg: format!("DOCTOR COMPLETE: {}", overall),
                duration_ms: 4000,
                refresh: false,
            });
        });
    }

    pub(crate) fn execute_platform_gc(&mut self, dry_run: bool) {
        self.platform.loading = true;
        let label = if dry_run { "DRY-RUN" } else { "APPLY" };
        self.show_status(&format!("RUNNING GC ({})...", label), 5000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            use crate::terminal::views::platform::{PlatformDataPayload, parse_gc_json};
            match client.run_gc(dry_run) {
                Ok(v) => {
                    let report = parse_gc_json(&v);
                    let summary = format!(
                        "GC {} DONE: {} freed",
                        label,
                        webergency_stack_core::cli::tui::format_bytes(report.freed_bytes)
                    );
                    let _ = tx.send(TaskResult::PlatformDataLoaded(PlatformDataPayload::Gc(
                        report,
                    )));
                    let _ = tx.send(TaskResult::QuickActionComplete {
                        status_msg: summary,
                        duration_ms: 4000,
                        refresh: false,
                    });
                }
                Err(e) => {
                    let _ = tx.send(TaskResult::PlatformLoadError(format!("GC failed: {}", e)));
                }
            }
        });
    }

    pub(crate) fn execute_platform_stop_task(&mut self, task_id: &str) {
        let id = task_id.to_string();
        self.platform.loading = true;
        self.show_status(&format!("STOPPING TASK {}...", id), 5000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || match client.destroy_task(&id) {
            Ok(()) => {
                if let Ok(tasks) = client.list_tasks() {
                    let _ = tx.send(TaskResult::PlatformDataLoaded(
                        crate::terminal::views::platform::PlatformDataPayload::Tasks(tasks),
                    ));
                }
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: format!("TASK {} STOPPED", id),
                    duration_ms: 3500,
                    refresh: false,
                });
            }
            Err(e) => {
                let _ = tx.send(TaskResult::PlatformLoadError(format!(
                    "Stop task failed: {}",
                    e
                )));
            }
        });
    }

    pub(crate) fn execute_platform_cancel_job(&mut self, job_id: &str) {
        let id = job_id.to_string();
        self.platform.loading = true;
        self.show_status(&format!("CANCELLING JOB {}...", id), 5000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || match client.cancel_job(&id) {
            Ok(_) => {
                if let Ok(v) = client.list_jobs(None) {
                    let rows = crate::terminal::views::platform::parse_jobs_json(&v);
                    let _ = tx.send(TaskResult::PlatformDataLoaded(
                        crate::terminal::views::platform::PlatformDataPayload::Jobs(rows),
                    ));
                }
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: format!("JOB {} CANCELLED", id),
                    duration_ms: 3500,
                    refresh: false,
                });
            }
            Err(e) => {
                let _ = tx.send(TaskResult::PlatformLoadError(format!(
                    "Cancel job failed: {}",
                    e
                )));
            }
        });
    }

    pub(crate) fn execute_platform_delete_job(&mut self, job_id: &str) {
        let id = job_id.to_string();
        self.platform.loading = true;
        self.show_status(&format!("DELETING JOB {}...", id), 5000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || match client.delete_job(&id) {
            Ok(_) => {
                if let Ok(v) = client.list_jobs(None) {
                    let rows = crate::terminal::views::platform::parse_jobs_json(&v);
                    let _ = tx.send(TaskResult::PlatformDataLoaded(
                        crate::terminal::views::platform::PlatformDataPayload::Jobs(rows),
                    ));
                }
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: format!("JOB {} DELETED", id),
                    duration_ms: 3500,
                    refresh: false,
                });
            }
            Err(e) => {
                let _ = tx.send(TaskResult::PlatformLoadError(format!(
                    "Delete job failed: {}",
                    e
                )));
            }
        });
    }

    pub(crate) fn execute_platform_toggle_schedule(&mut self, schedule_id: &str, paused: bool) {
        let id = schedule_id.to_string();
        self.platform.loading = true;
        let action_label = if paused { "RESUMING" } else { "PAUSING" };
        self.show_status(&format!("{} SCHEDULE {}...", action_label, id), 5000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            let res = if paused {
                client.resume_schedule(&id)
            } else {
                client.pause_schedule(&id)
            };
            match res {
                Ok(_) => {
                    if let Ok(v) = client.list_schedules() {
                        let rows = crate::terminal::views::platform::parse_schedules_json(&v);
                        let _ = tx.send(TaskResult::PlatformDataLoaded(
                            crate::terminal::views::platform::PlatformDataPayload::Schedules(rows),
                        ));
                    }
                    let done_label = if paused { "RESUMED" } else { "PAUSED" };
                    let _ = tx.send(TaskResult::QuickActionComplete {
                        status_msg: format!("SCHEDULE {} {}", id, done_label),
                        duration_ms: 3500,
                        refresh: false,
                    });
                }
                Err(e) => {
                    let _ = tx.send(TaskResult::PlatformLoadError(format!(
                        "Schedule update failed: {}",
                        e
                    )));
                }
            }
        });
    }

    pub(crate) fn execute_platform_trigger_schedule(&mut self, schedule_id: &str) {
        let id = schedule_id.to_string();
        self.platform.loading = true;
        self.show_status(&format!("TRIGGERING SCHEDULE {}...", id), 5000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || match client.trigger_schedule(&id) {
            Ok(_) => {
                if let Ok(v) = client.list_schedules() {
                    let rows = crate::terminal::views::platform::parse_schedules_json(&v);
                    let _ = tx.send(TaskResult::PlatformDataLoaded(
                        crate::terminal::views::platform::PlatformDataPayload::Schedules(rows),
                    ));
                }
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: format!("SCHEDULE {} TRIGGERED", id),
                    duration_ms: 3500,
                    refresh: false,
                });
            }
            Err(e) => {
                let _ = tx.send(TaskResult::PlatformLoadError(format!(
                    "Trigger schedule failed: {}",
                    e
                )));
            }
        });
    }

    pub(crate) fn execute_platform_delete_schedule(&mut self, schedule_id: &str) {
        let id = schedule_id.to_string();
        self.platform.loading = true;
        self.show_status(&format!("DELETING SCHEDULE {}...", id), 5000);
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || match client.delete_schedule(&id) {
            Ok(_) => {
                if let Ok(v) = client.list_schedules() {
                    let rows = crate::terminal::views::platform::parse_schedules_json(&v);
                    let _ = tx.send(TaskResult::PlatformDataLoaded(
                        crate::terminal::views::platform::PlatformDataPayload::Schedules(rows),
                    ));
                }
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: format!("SCHEDULE {} DELETED", id),
                    duration_ms: 3500,
                    refresh: false,
                });
            }
            Err(e) => {
                let _ = tx.send(TaskResult::PlatformLoadError(format!(
                    "Delete schedule failed: {}",
                    e
                )));
            }
        });
    }
}

fn extract_sorted_versions_from_npm_view(data: &ConfigValue) -> Vec<String> {
    let mut versions = Vec::new();
    let time_map = data.get("time").and_then(|t| t.as_object());

    if let Some(arr) = data.get("versions").and_then(|v| v.as_array()) {
        for v in arr.iter().rev() {
            if let Some(s) = v.as_str() {
                if let Some(tm) = time_map
                    && let Some(ts) = tm.get(s).and_then(|t| t.as_str())
                {
                    let date_part = ts.split('T').next().unwrap_or(ts);
                    versions.push(format!("{} ({})", s, date_part));
                } else {
                    versions.push(s.to_string());
                }
            }
        }
    } else if let Some(s) = data.get("versions").and_then(|v| v.as_str()) {
        if let Some(tm) = time_map
            && let Some(ts) = tm.get(s).and_then(|t| t.as_str())
        {
            let date_part = ts.split('T').next().unwrap_or(ts);
            versions.push(format!("{} ({})", s, date_part));
        } else {
            versions.push(s.to_string());
        }
    }

    if versions.is_empty() {
        versions.push("(no versions found)".to_string());
    }

    versions
}
