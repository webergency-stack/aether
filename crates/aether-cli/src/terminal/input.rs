use crate::terminal::confirm::{self, ConfirmKind, ConfirmResult};
use crate::terminal::forms::{
    ActiveForm, CreateInstanceForm, CreateInstanceFormField, FormField, FormKeyResult, FormModel,
    OrganizationForm, RegistryForm, ScaleForm, SettingsForm, UpdateInstanceForm,
    handle_click_field_generic,
};
use crate::terminal::{
    ClickAction, ContextMenu, ContextMenuOption, InstanceAction, InstanceTab, LogInspectSource,
    MenuColor, ServiceFilter, ServiceSort, SettingsFocus, SortBy, TaskResult, TerminalManager,
    ViewMode,
};
use crate::types;
use std::io::{Write, stdout};
use std::time::Duration;
use webergency_stack_core::cli::tui::{
    EnableMouseCapture, Event, InputField, KeyCode, KeyEvent, KeyModifiers, MouseButton,
    MouseEvent, MouseEventKind, PaletteAction, SelectField, execute, hit_test_regions,
    is_double_click_at, is_inside_context_menu,
};
use webergency_stack_core::json;

impl TerminalManager {
    pub(crate) fn resolve_confirm(&mut self, yes: bool) {
        if let Some(pdialog) = self.platform.pending_confirm.take() {
            if yes {
                use crate::terminal::views::platform::PlatformConfirm;
                match pdialog.kind {
                    PlatformConfirm::InstallRuntime { isolation } => {
                        self.execute_platform_install_runtime(&isolation);
                    }
                    PlatformConfirm::RunGc => {
                        self.execute_platform_gc(false);
                    }
                    PlatformConfirm::StopTask { task_id } => {
                        self.execute_platform_stop_task(&task_id);
                    }
                    PlatformConfirm::DeleteJob { job_id } => {
                        self.execute_platform_delete_job(&job_id);
                    }
                    PlatformConfirm::DeleteSchedule { schedule_id } => {
                        self.execute_platform_delete_schedule(&schedule_id);
                    }
                }
            }
            return;
        }

        let Some(dialog) = self.active_confirm.take() else {
            return;
        };

        match dialog.kind {
            ConfirmKind::InstanceAction(action) => {
                if yes {
                    self.execute_confirm_instance_action(action);
                }
            }
            ConfirmKind::CertbotPrompt(mut prompt) => {
                let domain = prompt.domains[prompt.current_domain_idx].clone();
                prompt.approvals.insert(domain, yes);
                prompt.current_domain_idx += 1;
                if prompt.current_domain_idx < prompt.domains.len() {
                    self.open_confirm(ConfirmKind::CertbotPrompt(prompt), true);
                } else {
                    self.execute_start_instance_with_approvals(
                        &prompt.instance_id,
                        &prompt.image,
                        &prompt.command,
                        Some(prompt.approvals),
                    );
                }
            }
            ConfirmKind::KillProcess => {
                if yes {
                    self.execute_kill_process();
                }
            }
            ConfirmKind::SystemAction { is_upgrade: _, cmd } => {
                if yes {
                    self.execute_system_command(cmd);
                }
            }
            ConfirmKind::InstallTool => {
                if yes {
                    self.install_container_tool();
                }
            }
            ConfirmKind::UseDocker => {
                if yes {
                    self.select_use_docker();
                }
            }
            ConfirmKind::DeleteRegistry(name) => {
                if yes {
                    self.execute_delete_registry(&name);
                }
            }
            ConfirmKind::DeleteOrg(scope) => {
                if yes {
                    self.execute_delete_organization(&scope);
                }
            }
            ConfirmKind::StopService(name) => {
                if yes {
                    self.execute_service_command("stop", &name);
                }
            }
            ConfirmKind::RestartService(name) => {
                if yes {
                    self.execute_service_command("restart", &name);
                }
            }
            ConfirmKind::RemoveInstance(name) => {
                if yes {
                    self.execute_remove_instance(&name);
                }
            }
            ConfirmKind::ClearCertificate(name) => {
                if yes {
                    self.execute_clear_certificate(&name);
                }
            }
            ConfirmKind::StartNewInstance(instance_id) => {
                let client = self.client.clone();
                let id_clone = instance_id.clone();
                if yes {
                    self.execute_start_instance(&instance_id);
                    std::thread::spawn(move || {
                        let _ =
                            client.send_command("/api/instance/enable", json!({ "id": id_clone }));
                    });
                } else {
                    std::thread::spawn(move || {
                        let _ =
                            client.send_command("/api/instance/disable", json!({ "id": id_clone }));
                    });
                    self.show_status("INSTANCE CREATED BUT NOT STARTED.", 3000);
                }
            }
        }
    }

    pub(crate) fn cancel_confirm(&mut self) {
        let Some(dialog) = self.active_confirm.take() else {
            return;
        };

        match dialog.kind {
            ConfirmKind::CertbotPrompt(prompt) => {
                if let Some(inst) = self
                    .instances
                    .iter_mut()
                    .find(|p| p.id == prompt.instance_id)
                    && inst.status == "STARTING"
                {
                    inst.status = "STOPPED".to_string();
                }
            }
            ConfirmKind::StartNewInstance(instance_id) => {
                let client = self.client.clone();
                std::thread::spawn(move || {
                    let _ =
                        client.send_command("/api/instance/disable", json!({ "id": instance_id }));
                });
                self.show_status("INSTANCE CREATED BUT NOT STARTED.", 3000);
            }
            _ => {}
        }
    }

    pub fn execute_click_action(&mut self, action: ClickAction, click_x: usize) {
        match action {
            ClickAction::SelectView(mode) => {
                self.view_mode = mode;
                self.scroll_offset = 0;
                self.right_pane_scroll = 0;
                self.selected_index = 0;
                if mode == ViewMode::Platform {
                    self.refresh_platform_active_tab();
                } else {
                    self.request_state_snapshot_async();
                }
            }
            ClickAction::SelectPlatformTab(tab) => {
                self.view_mode = ViewMode::Platform;
                self.platform.active_tab = tab;
                self.refresh_platform_active_tab();
            }
            ClickAction::SelectPlatformRow(idx) => {
                self.platform.select_row(idx);
            }
            ClickAction::SelectInstanceTab(tab) => {
                self.selected_instance_tab = tab;
                self.right_pane_scroll = 0;
                self.request_state_snapshot_async();
            }
            ClickAction::SortProcesses(col) => {
                self.set_sort_column(col);
            }
            ClickAction::SortServices(col) => {
                if self.service_sort == col {
                    self.service_sort_desc = !self.service_sort_desc;
                } else {
                    self.service_sort = col;
                    self.service_sort_desc = false;
                }
                self.update_filtered_services();
            }
            ClickAction::CloseHelp => {
                self.show_help = false;
            }
            ClickAction::SelectProcessRow(idx) => {
                self.selected_index = idx;
                self.right_pane_scroll = 0;
                self.request_state_snapshot_async();
            }
            ClickAction::SelectInstanceRow(idx) => {
                self.selected_instance_index = idx;
                self.right_pane_scroll = 0;
                self.request_state_snapshot_async();
            }
            ClickAction::SelectServiceRow(idx) => {
                self.selected_service_index = idx;
                self.right_pane_scroll = 0;
                self.request_state_snapshot_async();
            }
            ClickAction::SelectCertificateRow(idx) => {
                self.selected_certificate_index = idx;
                self.right_pane_scroll = 0;
            }
            ClickAction::ClickFormField(idx, start_x) => {
                let mut should_fetch_versions = false;
                if let Some(ref mut active_form) = self.active_form {
                    let already_focused = active_form.active_index() == idx;

                    if let ActiveForm::CreateInstance(f) = active_form
                        && !already_focused
                        && idx == 1
                    {
                        let pkg = f.package.value.trim().to_string();
                        if !pkg.is_empty() && Some(&pkg) != f.last_fetched_package.as_ref() {
                            should_fetch_versions = true;
                        }
                    }

                    match active_form {
                        ActiveForm::Settings(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                        ActiveForm::Registry(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                        ActiveForm::Org(f) => handle_click_field_generic(f, idx, click_x, start_x),
                        ActiveForm::CreateInstance(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                        ActiveForm::UpdateInstance(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                        ActiveForm::EnvMigration(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                        ActiveForm::EnvEditor(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                        ActiveForm::PortEditor(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                        ActiveForm::PortVariables(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                        ActiveForm::Scale(f) => {
                            handle_click_field_generic(f, idx, click_x, start_x)
                        }
                    }
                }
                if should_fetch_versions {
                    self.fetch_package_versions_for_form();
                }
            }
            ClickAction::SelectRegistryRow(idx) => {
                self.settings_focus = SettingsFocus::RegistriesList;
                self.selected_registry_index = idx;
            }
            ClickAction::SelectOrgRow(idx) => {
                self.settings_focus = SettingsFocus::OrganizationsList;
                self.selected_org_index = idx;
            }
            ClickAction::EditRegistryRow(idx) => {
                self.settings_focus = SettingsFocus::RegistriesList;
                self.selected_registry_index = idx;
                let mut list: Vec<(&String, &types::NpmRegistryConfig)> =
                    self.npm_registries.iter().collect();
                list.sort_by_key(|(k, _)| *k);
                if idx < list.len() {
                    let (name, cfg) = list[idx];
                    self.active_form = Some(ActiveForm::Registry(RegistryForm::new(
                        name.to_string(),
                        cfg.url.to_string(),
                        cfg.token.clone().unwrap_or_default(),
                    )));
                }
            }
            ClickAction::EditOrgRow(idx) => {
                self.settings_focus = SettingsFocus::OrganizationsList;
                self.selected_org_index = idx;
                let mut list: Vec<(&String, &String)> = self.npm_organizations.iter().collect();
                list.sort_by_key(|(k, _)| *k);
                if idx < list.len() {
                    let (scope, reg_name) = list[idx];
                    let mut registries_list: Vec<String> =
                        self.npm_registries.keys().cloned().collect();
                    registries_list.sort();
                    self.active_form = Some(ActiveForm::Org(OrganizationForm::new(
                        scope.to_string(),
                        SelectField::new(registries_list, reg_name),
                    )));
                }
            }
            ClickAction::ClickAddRegistry => {
                self.settings_focus = SettingsFocus::RegistriesAdd;
                self.active_form = Some(ActiveForm::Registry(RegistryForm::new(
                    String::new(),
                    "https://".to_string(),
                    String::new(),
                )));
            }
            ClickAction::ClickAddOrg => {
                self.settings_focus = SettingsFocus::OrganizationsAdd;
                let mut registries_list: Vec<String> =
                    self.npm_registries.keys().cloned().collect();
                registries_list.sort();
                self.active_form = Some(ActiveForm::Org(OrganizationForm::new(
                    String::new(),
                    SelectField::new(registries_list, String::new()),
                )));
            }
            ClickAction::ConfirmChoice(yes) => {
                self.resolve_confirm(yes);
            }
            ClickAction::TriggerKey(ch) => {
                let _ = self.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
            }
            ClickAction::FormSubmitActive => {
                if let Some(ref mut form) = self.active_form
                    && !form.validate()
                {
                    return;
                }
                if let Some(form) = self.active_form.take() {
                    match form {
                        ActiveForm::Settings(settings) => self.execute_save_config(&settings),
                        ActiveForm::Registry(registry) => self.execute_save_registry(&registry),
                        ActiveForm::Org(org) => self.execute_save_organization(&org),
                        ActiveForm::CreateInstance(create) => self.execute_create_instance(&create),
                        ActiveForm::UpdateInstance(update) => {
                            if let Some(instance) = self.instances.get(self.selected_instance_index)
                            {
                                let name = instance.id.clone();
                                let version = update.version.value();
                                self.start_update_instance_preview(&name, &version);
                            }
                        }
                        ActiveForm::EnvMigration(mig) => {
                            let (vars, removes, ports) = mig.into_update_payload();
                            self.execute_update_instance_reconciled(
                                &mig.instance_id,
                                &mig.target_version,
                                Some(vars),
                                if removes.is_empty() {
                                    None
                                } else {
                                    Some(removes)
                                },
                                false,
                                ports,
                            );
                        }
                        ActiveForm::EnvEditor(editor) => {
                            self.execute_save_env_editor(&editor);
                        }
                        ActiveForm::PortEditor(pe) => {
                            self.execute_save_port_editor(&pe);
                        }
                        ActiveForm::PortVariables(vars) => self.submit_port_variables(vars),
                        ActiveForm::Scale(sf) => {
                            self.execute_scale_instance(&sf);
                        }
                    }
                }
            }
            ClickAction::FormCancelActive => {
                if let Some(ActiveForm::PortVariables(vars)) = self.active_form.take() {
                    self.continue_to_env_editor(&vars.instance_id);
                }
                self.active_form = None;
            }
            ClickAction::SelectDropdownOption(idx) => {
                if let Some(ref mut active_form) = self.active_form {
                    let count = active_form.field_count();
                    let mut edited_field = None;
                    for i in 0..count {
                        if let FormField::Select(ref mut select) = active_form.field_at_mut(i)
                            && select.is_open
                        {
                            select.selected_idx = idx;
                            select.active_idx = idx;
                            select.is_open = false;
                            edited_field = Some(i);
                            break;
                        }
                    }
                    if let Some(field_idx) = edited_field {
                        active_form.clear_error_at(field_idx);
                    }
                }
            }
            ClickAction::ContextMenuOption(idx) => {
                if let Some(menu) = self.context_menu.take() {
                    self.execute_context_menu_option(menu, idx);
                }
            }
        }
    }

    pub fn execute_right_click_action(
        &mut self,
        action: ClickAction,
        mouse_x: usize,
        mouse_y: usize,
    ) {
        match action {
            ClickAction::SelectServiceRow(idx) => {
                if let Some(service) = self.filtered_services.get(idx) {
                    self.selected_service_index = idx;
                    let name = service.name.clone();
                    let start_name = name.clone();
                    let restart_name = name.clone();
                    let stop_name = name.clone();

                    self.context_menu = Some(ContextMenu {
                        x: mouse_x,
                        y: mouse_y,
                        options: vec![
                            ContextMenuOption {
                                label: "Start".to_string(),
                                color: MenuColor::Normal,
                                callback: Box::new(move |mgr| {
                                    mgr.execute_service_command("start", &start_name);
                                }),
                            },
                            ContextMenuOption {
                                label: "Restart".to_string(),
                                color: MenuColor::Yellow,
                                callback: Box::new(move |mgr| {
                                    mgr.open_confirm(
                                        ConfirmKind::RestartService(restart_name.clone()),
                                        false,
                                    );
                                }),
                            },
                            ContextMenuOption {
                                label: "Stop".to_string(),
                                color: MenuColor::Red,
                                callback: Box::new(move |mgr| {
                                    mgr.open_confirm(
                                        ConfirmKind::StopService(stop_name.clone()),
                                        false,
                                    );
                                }),
                            },
                        ],
                        selected_idx: 0,
                    });
                }
            }
            ClickAction::SelectRegistryRow(idx) => {
                let mut reg_list: Vec<(&String, &types::NpmRegistryConfig)> =
                    self.npm_registries.iter().collect();
                reg_list.sort_by_key(|(k, _)| *k);
                if idx < reg_list.len() {
                    let (name, _) = reg_list[idx];
                    self.selected_registry_index = idx;
                    self.settings_focus = SettingsFocus::RegistriesList;
                    let registry_name = name.clone();

                    self.context_menu = Some(ContextMenu {
                        x: mouse_x,
                        y: mouse_y,
                        options: vec![
                            ContextMenuOption {
                                label: "Edit".to_string(),
                                color: MenuColor::Normal,
                                callback: Box::new(move |mgr| {
                                    let sel_idx = mgr.selected_registry_index;
                                    mgr.execute_click_action(
                                        ClickAction::EditRegistryRow(sel_idx),
                                        0,
                                    );
                                }),
                            },
                            ContextMenuOption {
                                label: "Delete".to_string(),
                                color: MenuColor::Red,
                                callback: Box::new(move |mgr| {
                                    mgr.open_confirm(
                                        ConfirmKind::DeleteRegistry(registry_name.clone()),
                                        false,
                                    );
                                }),
                            },
                        ],
                        selected_idx: 0,
                    });
                }
            }
            ClickAction::SelectOrgRow(idx) => {
                let mut org_list: Vec<(&String, &String)> = self.npm_organizations.iter().collect();
                org_list.sort_by_key(|(k, _)| *k);
                if idx < org_list.len() {
                    let (scope, _) = org_list[idx];
                    self.selected_org_index = idx;
                    self.settings_focus = SettingsFocus::OrganizationsList;
                    let scope_name = scope.clone();

                    self.context_menu = Some(ContextMenu {
                        x: mouse_x,
                        y: mouse_y,
                        options: vec![
                            ContextMenuOption {
                                label: "Edit".to_string(),
                                color: MenuColor::Normal,
                                callback: Box::new(move |mgr| {
                                    let sel_idx = mgr.selected_org_index;
                                    mgr.execute_click_action(ClickAction::EditOrgRow(sel_idx), 0);
                                }),
                            },
                            ContextMenuOption {
                                label: "Delete".to_string(),
                                color: MenuColor::Red,
                                callback: Box::new(move |mgr| {
                                    mgr.open_confirm(
                                        ConfirmKind::DeleteOrg(scope_name.clone()),
                                        false,
                                    );
                                }),
                            },
                        ],
                        selected_idx: 0,
                    });
                }
            }
            ClickAction::SelectInstanceRow(idx) => {
                if let Some(instance) = self.instances.get(idx) {
                    self.selected_instance_index = idx;
                    let name = instance.id.clone();
                    let is_running = instance.status == "RUNNING";

                    let mut options = Vec::new();

                    if is_running {
                        options.push(ContextMenuOption {
                            label: "Stop".to_string(),
                            color: MenuColor::Red,
                            callback: Box::new(move |mgr| {
                                mgr.open_confirm(
                                    ConfirmKind::InstanceAction(InstanceAction::Stop),
                                    false,
                                );
                            }),
                        });

                        options.push(ContextMenuOption {
                            label: "Restart".to_string(),
                            color: MenuColor::Yellow,
                            callback: Box::new(move |mgr| {
                                mgr.open_confirm(
                                    ConfirmKind::InstanceAction(InstanceAction::Restart),
                                    false,
                                );
                            }),
                        });
                    } else {
                        let start_name = name.clone();
                        options.push(ContextMenuOption {
                            label: "Start".to_string(),
                            color: MenuColor::Normal,
                            callback: Box::new(move |mgr| {
                                mgr.execute_start_instance(&start_name);
                            }),
                        });
                    }

                    let update_instance = instance.clone();
                    options.push(ContextMenuOption {
                        label: "Update Version".to_string(),
                        color: MenuColor::Normal,
                        callback: Box::new(move |mgr| {
                            let package_name = update_instance
                                .package
                                .clone()
                                .unwrap_or_else(|| update_instance.id.clone());
                            mgr.active_form = Some(ActiveForm::UpdateInstance(
                                UpdateInstanceForm::new(SelectField::new(
                                    vec!["(fetching versions...)".to_string()],
                                    String::new(),
                                )),
                            ));
                            mgr.fetch_package_versions_for_update(&package_name);
                        }),
                    });

                    let remove_name = name.clone();
                    options.push(ContextMenuOption {
                        label: "Remove".to_string(),
                        color: MenuColor::Red,
                        callback: Box::new(move |mgr| {
                            mgr.open_confirm(
                                ConfirmKind::RemoveInstance(remove_name.clone()),
                                false,
                            );
                        }),
                    });

                    self.context_menu = Some(ContextMenu {
                        x: mouse_x,
                        y: mouse_y,
                        options,
                        selected_idx: 0,
                    });
                }
            }
            _ => {}
        }
    }

    fn execute_context_menu_option(&mut self, menu: ContextMenu, idx: usize) {
        if idx < menu.options.len() {
            (menu.options[idx].callback)(self);
        }
    }

    fn execute_service_command(&mut self, action_str: &str, name: &str) {
        self.show_status(
            &format!("Executing service {} on \"{}\"...", action_str, name),
            4000,
        );
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let act = action_str.to_string();
        let svc = name.to_string();

        std::thread::spawn(move || {
            let success =
                client.send_command(&format!("/api/service/{}", act), json!({ "name": svc }));
            let msg = if success {
                format!("Successfully executed {} on service \"{}\"", act, svc)
            } else {
                format!("Failed to execute {} on service \"{}\"", act, svc)
            };
            let _ = tx.send(TaskResult::QuickActionComplete {
                status_msg: msg,
                duration_ms: if success { 3000 } else { 4000 },
                refresh: true,
            });
        });
    }

    pub fn execute_double_click_action(&mut self, action: ClickAction, click_x: usize) {
        match action {
            ClickAction::SelectProcessRow(idx) => {
                self.selected_index = idx;
            }
            ClickAction::SelectInstanceRow(idx) => {
                self.selected_instance_index = idx;
                if let Some(instance) = self.instances.get(idx) {
                    let name = instance.id.clone();

                    if instance.status == "RUNNING" {
                        self.open_confirm(
                            ConfirmKind::InstanceAction(InstanceAction::Restart),
                            false,
                        );
                    } else {
                        self.execute_start_instance(&name);
                    }
                }
            }
            ClickAction::SelectRegistryRow(idx) => {
                self.execute_click_action(ClickAction::EditRegistryRow(idx), click_x);
            }
            ClickAction::SelectOrgRow(idx) => {
                self.execute_click_action(ClickAction::EditOrgRow(idx), click_x);
            }
            other => {
                self.execute_click_action(other, click_x);
            }
        }
    }

    pub fn handle_event(&mut self, event: Event) -> bool {
        if self.editor_state.is_some() {
            match event {
                Event::Key(key) => {
                    let mut editor = self.editor_state.take().unwrap();
                    let exit_editor = editor.handle_key(key, &self.client);
                    if !exit_editor {
                        self.editor_state = Some(editor);
                    } else {
                        self.request_state_snapshot_async();
                        if editor.file_type == "env"
                            && let Some(id) = editor.pod_id.clone()
                        {
                            self.check_port_variables_and_continue(&id);
                        }
                    }
                }
                Event::Mouse(mouse) => {
                    let mut editor = self.editor_state.take().unwrap();
                    let exit_editor = editor.handle_mouse(
                        mouse,
                        self.terminal_width as usize,
                        self.terminal_height as usize,
                        &self.client,
                    );
                    if !exit_editor {
                        self.editor_state = Some(editor);
                    } else {
                        self.request_state_snapshot_async();
                        if editor.file_type == "env"
                            && let Some(id) = editor.pod_id.clone()
                        {
                            self.check_port_variables_and_continue(&id);
                        }
                    }
                }
                _ => {}
            }
            return false;
        }

        if self.capabilities_state.is_some() {
            match event {
                Event::Key(key) => {
                    let mut cap_editor = self.capabilities_state.take().unwrap();
                    let exit_cap = cap_editor.handle_key(key, &self.client);
                    if !exit_cap {
                        self.capabilities_state = Some(cap_editor);
                    } else {
                        self.request_state_snapshot_async();
                    }
                }
                Event::Mouse(mouse) => {
                    let mut cap_editor = self.capabilities_state.take().unwrap();
                    let exit_cap = cap_editor.handle_mouse(
                        mouse,
                        self.terminal_width as usize,
                        self.terminal_height as usize,
                        &self.client,
                    );
                    if !exit_cap {
                        self.capabilities_state = Some(cap_editor);
                    } else {
                        self.request_state_snapshot_async();
                    }
                }
                _ => {}
            }
            return false;
        }

        match event {
            Event::Key(key) => self.handle_key(key),
            Event::Mouse(mouse) => self.handle_mouse(mouse),
            Event::Resize(w, h) => {
                self.terminal_width = w;
                self.terminal_height = h;
                self.diff_engine.invalidate();
                print!("\x1b[2J\x1b[H");
                let _ = stdout().flush();
                false
            }
            _ => false,
        }
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent) -> bool {
        if self.view_mode == ViewMode::LogInspect {
            let view_height = self.terminal_height.saturating_sub(2) as usize;
            if self
                .log_viewer
                .handle_mouse(mouse, self.terminal_width as usize, view_height)
            {
                self.view_mode = ViewMode::Instances;
                self.log_viewer.lines.clear();
            }
            return false;
        }

        let x = mouse.column as usize;
        let y = mouse.row as usize;

        if self.show_help {
            if mouse.kind == MouseEventKind::Down(MouseButton::Left) {
                self.show_help = false;
            }
            return false;
        }

        if self.command_palette.is_some() {
            if mouse.kind == MouseEventKind::Down(MouseButton::Left) {
                if let Some(region) = hit_test_regions(&self.touch_regions, x, y) {
                    self.command_palette = None;
                    self.execute_click_action(region.action, x);
                } else {
                    self.command_palette = None;
                }
            }
            return false;
        }

        if let Some(ref menu) = self.context_menu {
            let inside = is_inside_context_menu(
                menu.x,
                menu.y,
                menu.max_label_len(),
                menu.options.len(),
                self.terminal_width as usize,
                self.terminal_height as usize,
                x,
                y,
            );
            if mouse.kind == MouseEventKind::Down(MouseButton::Left) && !inside {
                self.context_menu = None;
                return false;
            }
            if mouse.kind == MouseEventKind::Down(MouseButton::Right) {
                self.context_menu = None;
                if inside {
                    return false;
                }
            }
        }

        match mouse.kind {
            MouseEventKind::Scroll(MouseButton::WheelUp) => {
                if let Some(ref mut menu) = self.context_menu {
                    if menu.selected_idx > 0 {
                        menu.selected_idx -= 1;
                    } else if !menu.options.is_empty() {
                        menu.selected_idx = menu.options.len() - 1;
                    }
                } else if let Some(ref mut active_form) = self.active_form {
                    let count = active_form.field_count();
                    for i in 0..count {
                        if let FormField::Select(ref mut select) = active_form.field_at_mut(i)
                            && select.is_open
                        {
                            if select.active_idx > 0 {
                                select.active_idx -= 1;
                            }
                            break;
                        }
                    }
                } else if self.active_confirm.is_none() {
                    let split_x = (self.terminal_width as usize * 58) / 100;
                    if (self.view_mode == ViewMode::Processes
                        || self.view_mode == ViewMode::Services)
                        && x > split_x
                    {
                        self.right_pane_scroll = self.right_pane_scroll.saturating_sub(2);
                    } else {
                        self.navigate_up();
                    }
                }
            }
            MouseEventKind::Scroll(MouseButton::WheelDown) => {
                if let Some(ref mut menu) = self.context_menu {
                    if menu.selected_idx + 1 < menu.options.len() {
                        menu.selected_idx += 1;
                    } else {
                        menu.selected_idx = 0;
                    }
                } else if let Some(ref mut active_form) = self.active_form {
                    let count = active_form.field_count();
                    for i in 0..count {
                        if let FormField::Select(ref mut select) = active_form.field_at_mut(i)
                            && select.is_open
                        {
                            if select.active_idx + 1 < select.options.len() {
                                select.active_idx += 1;
                            }
                            break;
                        }
                    }
                } else if self.active_confirm.is_none() {
                    let split_x = (self.terminal_width as usize * 58) / 100;
                    if (self.view_mode == ViewMode::Processes
                        || self.view_mode == ViewMode::Services)
                        && x > split_x
                    {
                        self.right_pane_scroll = self.right_pane_scroll.saturating_add(2);
                    } else {
                        self.navigate_down();
                    }
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let mut dropdown_open = false;
                if let Some(ref mut active_form) = self.active_form {
                    let count = active_form.field_count();
                    for i in 0..count {
                        if let FormField::Select(ref select) = active_form.field_at_mut(i)
                            && select.is_open
                        {
                            dropdown_open = true;
                            break;
                        }
                    }
                }

                let clicked_region = hit_test_regions(&self.touch_regions, x, y);

                if dropdown_open {
                    if let Some(ref region) = clicked_region
                        && let ClickAction::SelectDropdownOption(_) = region.action
                    {
                        self.execute_click_action(region.action.clone(), x);
                    } else if let Some(ref mut active_form) = self.active_form {
                        let count = active_form.field_count();
                        for i in 0..count {
                            if let FormField::Select(ref mut select) = active_form.field_at_mut(i) {
                                select.is_open = false;
                            }
                        }
                    }
                    return false;
                }

                if let Some(region) = clicked_region {
                    let is_double_click = is_double_click_at(
                        &mut self.last_click_time,
                        &mut self.last_click_pos,
                        x,
                        y,
                        Duration::from_millis(400),
                    );

                    if is_double_click {
                        self.execute_double_click_action(region.action, x);
                    } else {
                        self.execute_click_action(region.action, x);
                    }
                }
            }
            MouseEventKind::Down(MouseButton::Right) => {
                if let Some(region) = hit_test_regions(&self.touch_regions, x, y) {
                    self.execute_right_click_action(region.action, x, y);
                }
            }
            _ => {}
        }

        false
    }

    fn navigate_up(&mut self) {
        self.right_pane_scroll = 0;
        if (self.view_mode == ViewMode::Instances) {
            if (self.selected_instance_index > 0) {
                self.selected_instance_index -= 1;
            }
        } else if (self.view_mode == ViewMode::Services) {
            if (self.selected_service_index > 0) {
                self.selected_service_index -= 1;
            }
        } else if (self.view_mode == ViewMode::Settings) {
            self.handle_settings_up();
        } else if (self.view_mode == ViewMode::Certificates) {
            if (self.selected_certificate_index > 0) {
                self.selected_certificate_index -= 1;
            }
        } else if (self.view_mode == ViewMode::Platform) {
            self.platform.navigate_up(1);
        } else {
            if (self.selected_index > 0) {
                self.selected_index -= 1;
            }
        }
    }

    fn navigate_down(&mut self) {
        self.right_pane_scroll = 0;
        if (self.view_mode == ViewMode::Instances) {
            if (self.selected_instance_index + 1 < self.instances.len()) {
                self.selected_instance_index += 1;
            }
        } else if (self.view_mode == ViewMode::Services) {
            if (self.selected_service_index + 1 < self.filtered_services.len()) {
                self.selected_service_index += 1;
            }
        } else if (self.view_mode == ViewMode::Settings) {
            self.handle_settings_down();
        } else if (self.view_mode == ViewMode::Certificates) {
            if (self.selected_certificate_index + 1 < self.certificates.len()) {
                self.selected_certificate_index += 1;
            }
        } else if (self.view_mode == ViewMode::Platform) {
            self.platform.navigate_down(1);
        } else {
            if (self.selected_index + 1 < self.filtered_processes.len()) {
                self.selected_index += 1;
            }
        }
    }

    fn handle_key_new(&mut self, key: KeyEvent) -> bool {
        if (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c')) {
            return true;
        }

        if (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('l')) {
            self.diff_engine.invalidate();
            print!("\x1b[2J\x1b[H");
            let _ = stdout().flush();
            return false;
        }

        if self.view_mode == ViewMode::LogInspect {
            if key.code == KeyCode::Tab && !self.log_viewer.is_searching {
                if let Some(instance_id) = self
                    .instances
                    .get(self.selected_instance_index)
                    .map(|p| p.id.clone())
                {
                    let next_source = match self.log_inspect_source {
                        LogInspectSource::Instance => LogInspectSource::Aether,
                        LogInspectSource::Aether => LogInspectSource::Instance,
                    };
                    let (source_str, title) = match next_source {
                        LogInspectSource::Instance => (
                            "instance",
                            format!(
                                "{} — Process Log (instance.log)",
                                self.format_instance_display_name(&instance_id)
                            ),
                        ),
                        LogInspectSource::Aether => (
                            "aether",
                            format!(
                                "{} — Aether Management Log (aether.log)",
                                self.format_instance_display_name(&instance_id)
                            ),
                        ),
                    };
                    self.log_inspect_source = next_source;
                    self.show_status(&format!("Switching to {} log...", source_str), 2000);
                    let client = self.client.clone();
                    let tx = self.task_tx.clone();
                    std::thread::spawn(move || {
                        let result = client.fetch_instance_logs_with_source(
                            &instance_id,
                            20000,
                            None,
                            source_str,
                        );
                        let _ = tx.send(TaskResult::InstanceLogsLoaded {
                            title,
                            source: next_source,
                            result,
                        });
                    });
                }
                return false;
            }
            let view_height = self.terminal_height.saturating_sub(2) as usize;
            if self.log_viewer.handle_key(key.code, view_height) {
                let _ = execute!(std::io::stdout(), EnableMouseCapture);
                self.view_mode = ViewMode::Instances;
                self.log_viewer.lines.clear();
            }
            return false;
        }

        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter
            ) {
                self.show_help = false;
            }
            return false;
        }

        if let Some(ref mut palette) = self.command_palette {
            match palette.handle_key(key.code, 10) {
                PaletteAction::Cancel => {
                    self.command_palette = None;
                }
                PaletteAction::Execute(action) => {
                    self.command_palette = None;
                    self.execute_click_action(action, 0);
                }
                PaletteAction::Changed | PaletteAction::None => {}
            }
            return false;
        }

        if let Some(ref mut menu) = self.context_menu {
            match key.code {
                KeyCode::Up => {
                    if menu.selected_idx > 0 {
                        menu.selected_idx -= 1;
                    } else {
                        menu.selected_idx = menu.options.len() - 1;
                    }
                    return false;
                }
                KeyCode::Down => {
                    if menu.selected_idx + 1 < menu.options.len() {
                        menu.selected_idx += 1;
                    } else {
                        menu.selected_idx = 0;
                    }
                    return false;
                }
                KeyCode::Enter => {
                    let idx = menu.selected_idx;
                    if let Some(menu_taken) = self.context_menu.take() {
                        self.execute_context_menu_option(menu_taken, idx);
                    }
                    return false;
                }
                KeyCode::Esc => {
                    self.context_menu = None;
                    return false;
                }
                _ => {
                    return false;
                }
            }
        }

        // 1. Unified Confirmation Modal
        if let Some(ref mut pdialog) = self.platform.pending_confirm {
            if key.code == KeyCode::Esc {
                self.platform.pending_confirm = None;
                return false;
            }
            let res = confirm::handle_confirm_key(key.code, &mut pdialog.yes_selected);
            match res {
                ConfirmResult::Yes => self.resolve_confirm(true),
                ConfirmResult::Dismiss => self.resolve_confirm(false),
                ConfirmResult::None => {}
            }
            return false;
        }

        if let Some(ref mut dialog) = self.active_confirm {
            if key.code == KeyCode::Esc {
                self.cancel_confirm();
                return false;
            }

            let res = confirm::handle_confirm_key(key.code, &mut dialog.yes_selected);
            match res {
                ConfirmResult::Yes => {
                    self.resolve_confirm(true);
                }
                ConfirmResult::Dismiss => {
                    self.resolve_confirm(false);
                }
                ConfirmResult::None => {}
            }
            return false;
        }

        // 2. Form Input Fields
        if let Some(ref mut form) = self.active_form {
            let mut should_fetch_versions = false;
            let mut pkg_name = None;

            if let ActiveForm::CreateInstance(f) = form
                && f.active_field == CreateInstanceFormField::Package
            {
                pkg_name = Some(f.package.value.trim().to_string());
            }

            if let ActiveForm::EnvEditor(ref env_form) = *form
                && key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('x') | KeyCode::Char('X'))
            {
                let editor = crate::editor::TextEditor::new(
                    format!("instances/{}/.env", env_form.instance_id),
                    env_form.to_raw_env(),
                    "env".to_string(),
                    false,
                    Some(env_form.instance_id.clone()),
                );
                self.active_form = None;
                self.editor_state = Some(editor);
                return false;
            }
            match form.handle_key(key) {
                FormKeyResult::Consumed => {
                    if let ActiveForm::CreateInstance(f) = form
                        && f.active_field == CreateInstanceFormField::Version
                        && let Some(ref name) = pkg_name
                        && !name.is_empty()
                        && Some(name) != f.last_fetched_package.as_ref()
                    {
                        should_fetch_versions = true;
                    }
                }
                FormKeyResult::Submit(f) => {
                    self.active_form = None;
                    match f {
                        ActiveForm::Settings(settings) => self.execute_save_config(&settings),
                        ActiveForm::Registry(registry) => self.execute_save_registry(&registry),
                        ActiveForm::Org(org) => self.execute_save_organization(&org),
                        ActiveForm::CreateInstance(create) => self.execute_create_instance(&create),
                        ActiveForm::UpdateInstance(update) => {
                            if let Some(instance) = self.instances.get(self.selected_instance_index)
                            {
                                let name = instance.id.clone();
                                let version = update.version.value();
                                self.start_update_instance_preview(&name, &version);
                            }
                        }
                        ActiveForm::EnvMigration(mig) => {
                            let (vars, removes, ports) = mig.into_update_payload();
                            self.execute_update_instance_reconciled(
                                &mig.instance_id,
                                &mig.target_version,
                                Some(vars),
                                if removes.is_empty() {
                                    None
                                } else {
                                    Some(removes)
                                },
                                false,
                                ports,
                            );
                        }
                        ActiveForm::EnvEditor(editor) => {
                            self.execute_save_env_editor(&editor);
                        }
                        ActiveForm::PortEditor(pe) => {
                            self.execute_save_port_editor(&pe);
                        }
                        ActiveForm::PortVariables(vars) => self.submit_port_variables(vars),
                        ActiveForm::Scale(sf) => {
                            self.execute_scale_instance(&sf);
                        }
                    }
                    return false;
                }
                FormKeyResult::Cancel => {
                    if let Some(ActiveForm::PortVariables(vars)) = self.active_form.take() {
                        self.continue_to_env_editor(&vars.instance_id);
                    }
                    self.active_form = None;
                    return false;
                }
            }

            if should_fetch_versions {
                self.fetch_package_versions_for_form();
            }
            return false;
        }

        // 3. Main Search/Filter Mode
        if (self.is_filter_mode) {
            match (key.code) {
                KeyCode::Esc => {
                    self.is_filter_mode = false;
                    self.filter_query.clear();
                    if self.view_mode == ViewMode::Processes {
                        self.selected_index = 0;
                        self.scroll_offset = 0;
                        self.update_filtered_list();
                    }
                }
                KeyCode::Enter => {
                    self.is_filter_mode = false;
                }
                KeyCode::Backspace => {
                    self.filter_query.pop();
                    if self.view_mode == ViewMode::Processes {
                        self.selected_index = 0;
                        self.scroll_offset = 0;
                        self.update_filtered_list();
                    }
                }
                KeyCode::Char(c) => {
                    self.filter_query.push(c);
                    if self.view_mode == ViewMode::Processes {
                        self.selected_index = 0;
                        self.scroll_offset = 0;
                        self.update_filtered_list();
                    }
                }
                _ => {}
            }

            return false;
        }

        // Global Command Palette & Help Shortcuts
        if (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p'))
            || key.code == KeyCode::Char(':')
        {
            self.open_command_palette();
            return false;
        }

        if key.code == KeyCode::Char('?') {
            self.show_help = !self.show_help;
            return false;
        }

        // 4. Default Key Actions
        match (key.code) {
            KeyCode::Left | KeyCode::Right => {
                if (self.view_mode == ViewMode::Settings && self.active_form.is_none()) {
                    self.settings_focus = match self.settings_focus {
                        SettingsFocus::RegistriesList | SettingsFocus::RegistriesAdd => {
                            SettingsFocus::OrganizationsAdd
                        }
                        SettingsFocus::OrganizationsList | SettingsFocus::OrganizationsAdd => {
                            SettingsFocus::RegistriesAdd
                        }
                    };
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                // Char 'k' only navigates if we are in Instances or Services.
                // In processes/host mode, Char 'k' is mapped to Process Kill.
                if key.code == KeyCode::Char('k') && self.view_mode == ViewMode::Processes {
                    if (!self.filtered_processes.is_empty()) {
                        self.open_confirm(ConfirmKind::KillProcess, false);
                    }
                } else {
                    self.navigate_up();
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.navigate_down();
            }
            KeyCode::Tab => {
                self.view_mode = match (self.view_mode) {
                    ViewMode::Instances => ViewMode::Processes,
                    ViewMode::Processes => ViewMode::Services,
                    ViewMode::Services => ViewMode::OS,
                    ViewMode::OS => ViewMode::Settings,
                    ViewMode::Settings => ViewMode::Certificates,
                    ViewMode::Certificates => ViewMode::Platform,
                    ViewMode::Platform => ViewMode::Instances,
                    ViewMode::LogInspect => ViewMode::LogInspect,
                };
                self.right_pane_scroll = 0;
                if self.view_mode == ViewMode::Platform {
                    self.refresh_platform_active_tab();
                } else {
                    self.request_state_snapshot_async();
                }
            }
            KeyCode::BackTab => {
                self.view_mode = match (self.view_mode) {
                    ViewMode::Instances => ViewMode::Platform,
                    ViewMode::Processes => ViewMode::Instances,
                    ViewMode::Services => ViewMode::Processes,
                    ViewMode::OS => ViewMode::Services,
                    ViewMode::Settings => ViewMode::OS,
                    ViewMode::Certificates => ViewMode::Settings,
                    ViewMode::Platform => ViewMode::Certificates,
                    ViewMode::LogInspect => ViewMode::LogInspect,
                };
                self.right_pane_scroll = 0;
                if self.view_mode == ViewMode::Platform {
                    self.refresh_platform_active_tab();
                } else {
                    self.request_state_snapshot_async();
                }
            }
            KeyCode::PageUp => {
                self.right_pane_scroll = 0;
                if (self.view_mode == ViewMode::Instances) {
                    self.selected_instance_index = self.selected_instance_index.saturating_sub(10);
                } else if (self.view_mode == ViewMode::Services) {
                    self.selected_service_index = self.selected_service_index.saturating_sub(10);
                } else if (self.view_mode == ViewMode::Platform) {
                    self.platform.navigate_up(10);
                } else {
                    self.selected_index = self.selected_index.saturating_sub(10);
                }
            }
            KeyCode::PageDown => {
                self.right_pane_scroll = 0;
                if (self.view_mode == ViewMode::Instances) {
                    self.selected_instance_index = (self.selected_instance_index + 10)
                        .min(self.instances.len().saturating_sub(1));
                } else if (self.view_mode == ViewMode::Services) {
                    self.selected_service_index = (self.selected_service_index + 10)
                        .min(self.filtered_services.len().saturating_sub(1));
                } else if (self.view_mode == ViewMode::Platform) {
                    self.platform.navigate_down(10);
                } else {
                    self.selected_index = (self.selected_index + 10)
                        .min(self.filtered_processes.len().saturating_sub(1));
                }
            }
            KeyCode::Char('/') => {
                if (self.view_mode == ViewMode::Processes || self.view_mode == ViewMode::Instances)
                {
                    self.is_filter_mode = true;
                    self.filter_query.clear();
                }
            }
            KeyCode::Char('S') => {
                if self.view_mode == ViewMode::Instances
                    && let Some(instance) = self.instances.get(self.selected_instance_index)
                {
                    let rep = instance.replicas.as_ref();
                    let count = rep.map(|r| r.count).unwrap_or(1);
                    let mode = rep.map(|r| r.mode.as_str()).unwrap_or("process");
                    let step = rep.map(|r| r.port_step).unwrap_or(1);
                    let hash = rep.and_then(|r| r.hash.as_deref());
                    let strategy = rep.and_then(|r| r.strategy.as_deref());
                    let max_surge = rep.and_then(|r| r.max_surge);
                    self.active_form = Some(ActiveForm::Scale(ScaleForm::new(
                        &instance.id,
                        count,
                        mode,
                        step,
                        hash,
                        strategy,
                        max_surge,
                    )));
                }
            }
            KeyCode::Char('s') => {
                if (self.view_mode == ViewMode::Processes) {
                    self.sort_desc = !self.sort_desc;
                    self.sort_processes();
                    self.update_filtered_list();
                } else if (self.view_mode == ViewMode::Instances)
                    && let Some(instance) = self.instances.get(self.selected_instance_index)
                {
                    let name = instance.id.clone();
                    let status = instance.status.clone();

                    if (status == "RUNNING") {
                        self.open_confirm(ConfirmKind::InstanceAction(InstanceAction::Stop), false);
                    } else {
                        self.execute_start_instance(&name);
                    }
                }
            }
            KeyCode::Char('t') => {
                if (self.view_mode == ViewMode::Processes) {
                    self.process_tree_mode = !self.process_tree_mode;
                    self.update_filtered_list();
                } else if (self.view_mode == ViewMode::Instances) {
                    if let Some(instance) = self.instances.get(self.selected_instance_index)
                        && (instance.status == "RUNNING")
                    {
                        self.open_confirm(ConfirmKind::InstanceAction(InstanceAction::Stop), false);
                    }
                } else if (self.view_mode == ViewMode::Services) {
                    self.service_sort = ServiceSort::Uptime;
                    self.service_sort_desc = !self.service_sort_desc;
                    self.update_filtered_services();
                } else if self.view_mode == ViewMode::Platform
                    && self.platform.active_tab
                        == crate::terminal::views::platform::PlatformTab::Schedules
                    && let Some(sched) = self
                        .platform
                        .schedules
                        .get(self.platform.selected_schedule_index)
                {
                    let id = sched.id.clone();
                    self.execute_platform_trigger_schedule(&id);
                }
            }
            KeyCode::Char(' ') => {
                if self.view_mode == ViewMode::Processes && self.process_tree_mode {
                    self.toggle_selected_process_branch();
                }
            }
            KeyCode::Char('r') => {
                if (self.view_mode == ViewMode::Instances)
                    && let Some(instance) = self.instances.get(self.selected_instance_index)
                    && (instance.status == "RUNNING")
                {
                    self.open_confirm(ConfirmKind::InstanceAction(InstanceAction::Restart), false);
                }
            }
            KeyCode::Char('x') => {
                if (self.view_mode == ViewMode::Instances) {
                    if let Some(instance) = self.instances.get(self.selected_instance_index) {
                        self.open_confirm(ConfirmKind::RemoveInstance(instance.id.clone()), false);
                    }
                } else if (self.view_mode == ViewMode::Certificates)
                    && let Some(cert) = self.certificates.get(self.selected_certificate_index)
                {
                    self.open_confirm(ConfirmKind::ClearCertificate(cert.name.clone()), false);
                } else if self.view_mode == ViewMode::Platform {
                    use crate::terminal::views::platform::{
                        PlatformConfirm, PlatformConfirmDialog, PlatformTab,
                    };
                    match self.platform.active_tab {
                        PlatformTab::Tasks => {
                            if let Some(t) =
                                self.platform.tasks.get(self.platform.selected_task_index)
                            {
                                self.platform.pending_confirm = Some(PlatformConfirmDialog::new(
                                    PlatformConfirm::StopTask {
                                        task_id: t.id.clone(),
                                    },
                                    false,
                                ));
                            }
                        }
                        PlatformTab::Jobs => {
                            if let Some(j) =
                                self.platform.jobs.get(self.platform.selected_job_index)
                            {
                                self.platform.pending_confirm = Some(PlatformConfirmDialog::new(
                                    PlatformConfirm::DeleteJob {
                                        job_id: j.id.clone(),
                                    },
                                    false,
                                ));
                            }
                        }
                        PlatformTab::Schedules => {
                            if let Some(s) = self
                                .platform
                                .schedules
                                .get(self.platform.selected_schedule_index)
                            {
                                self.platform.pending_confirm = Some(PlatformConfirmDialog::new(
                                    PlatformConfirm::DeleteSchedule {
                                        schedule_id: s.id.clone(),
                                    },
                                    false,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }
            KeyCode::Char('R') => {
                if self.view_mode == ViewMode::Platform {
                    self.refresh_platform_active_tab();
                }
            }
            KeyCode::Char('[') => {
                if self.view_mode == ViewMode::Platform {
                    self.platform.active_tab = self.platform.active_tab.prev();
                    self.refresh_platform_active_tab();
                }
            }
            KeyCode::Char(']') => {
                if self.view_mode == ViewMode::Platform {
                    self.platform.active_tab = self.platform.active_tab.next();
                    self.refresh_platform_active_tab();
                }
            }
            KeyCode::Char('7') => {
                self.view_mode = ViewMode::Platform;
                self.right_pane_scroll = 0;
                self.refresh_platform_active_tab();
            }
            KeyCode::Char('4') => {
                if self.view_mode == ViewMode::Instances {
                    self.selected_instance_tab = InstanceTab::AetherLog;
                    self.right_pane_scroll = 0;
                    self.request_state_snapshot_async();
                } else if self.view_mode == ViewMode::Platform {
                    self.platform.active_tab =
                        crate::terminal::views::platform::PlatformTab::Schedules;
                    self.refresh_platform_active_tab();
                }
            }
            KeyCode::Char('5') => {
                if self.view_mode == ViewMode::Platform {
                    self.platform.active_tab =
                        crate::terminal::views::platform::PlatformTab::Usage;
                    self.refresh_platform_active_tab();
                }
            }
            KeyCode::Char('G') => {
                if self.view_mode == ViewMode::Platform
                    && self.platform.active_tab
                        == crate::terminal::views::platform::PlatformTab::Runtimes
                {
                    self.platform.pending_confirm =
                        Some(crate::terminal::views::platform::PlatformConfirmDialog::new(
                            crate::terminal::views::platform::PlatformConfirm::RunGc,
                            false,
                        ));
                }
            }
            KeyCode::Char('E') => {
                if (self.view_mode == ViewMode::Settings) {
                    self.show_status("Fetching daemon configuration...", 3000);
                    let client = self.client.clone();
                    let tx = self.task_tx.clone();
                    std::thread::spawn(move || match client.fetch_daemon_config_raw() {
                        Ok(content) => {
                            let editor = crate::editor::TextEditor::new(
                                "aether.yml".to_string(),
                                content,
                                "yaml".to_string(),
                                false,
                                None,
                            );
                            let _ = tx.send(TaskResult::OpenTextEditor(editor));
                        }
                        Err(err) => {
                            let _ = tx.send(TaskResult::QuickActionComplete {
                                status_msg: format!("Error: {}", err),
                                duration_ms: 4000,
                                refresh: false,
                            });
                        }
                    });
                }
            }

            KeyCode::Char('1') => {
                if (self.view_mode == ViewMode::Instances) {
                    self.selected_instance_tab = InstanceTab::Details;
                    self.right_pane_scroll = 0;
                    self.request_state_snapshot_async();
                } else if self.view_mode == ViewMode::Platform {
                    self.platform.active_tab =
                        crate::terminal::views::platform::PlatformTab::Runtimes;
                    self.refresh_platform_active_tab();
                }
            }
            KeyCode::Char('2') => {
                if (self.view_mode == ViewMode::Instances) {
                    self.selected_instance_tab = InstanceTab::Networking;
                    self.right_pane_scroll = 0;
                    self.request_state_snapshot_async();
                } else if self.view_mode == ViewMode::Platform {
                    self.platform.active_tab =
                        crate::terminal::views::platform::PlatformTab::Tasks;
                    self.refresh_platform_active_tab();
                }
            }
            KeyCode::Char('3') => {
                if (self.view_mode == ViewMode::Instances) {
                    self.selected_instance_tab = InstanceTab::InstanceLog;
                    self.right_pane_scroll = 0;
                    self.request_state_snapshot_async();
                } else if self.view_mode == ViewMode::Platform {
                    self.platform.active_tab =
                        crate::terminal::views::platform::PlatformTab::Jobs;
                    self.refresh_platform_active_tab();
                }
            }
            KeyCode::Char('p') => {
                if (self.view_mode == ViewMode::Processes) {
                    self.set_sort_column(SortBy::Pid);
                } else if self.view_mode == ViewMode::Instances {
                    let instance_name = self
                        .instances
                        .get(self.selected_instance_index)
                        .map(|p| p.id.clone());
                    if let Some(name) = instance_name {
                        self.show_status("Fetching port bindings...", 3000);
                        let client = self.client.clone();
                        let tx = self.task_tx.clone();
                        std::thread::spawn(move || match client.fetch_instance_ports(&name) {
                            Ok((active_ports, exposed_ports)) => {
                                let _ = tx.send(TaskResult::PortEditorLoaded {
                                    instance_id: name,
                                    active_ports,
                                    exposed_ports,
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(TaskResult::QuickActionComplete {
                                    status_msg: format!("Error: {}", err),
                                    duration_ms: 4000,
                                    refresh: false,
                                });
                            }
                        });
                    }
                } else if self.view_mode == ViewMode::Platform
                    && self.platform.active_tab
                        == crate::terminal::views::platform::PlatformTab::Schedules
                    && let Some(sched) = self
                        .platform
                        .schedules
                        .get(self.platform.selected_schedule_index)
                {
                    let id = sched.id.clone();
                    let paused = sched.paused;
                    self.execute_platform_toggle_schedule(&id, paused);
                }
            }
            KeyCode::Char('c') => {
                if (self.view_mode == ViewMode::Processes) {
                    self.set_sort_column(SortBy::Cpu);
                } else if (self.view_mode == ViewMode::Instances) {
                    self.active_form = Some(ActiveForm::CreateInstance(CreateInstanceForm::new()));
                } else if self.view_mode == ViewMode::Platform
                    && self.platform.active_tab
                        == crate::terminal::views::platform::PlatformTab::Jobs
                    && let Some(job) = self.platform.jobs.get(self.platform.selected_job_index)
                {
                    let id = job.id.clone();
                    self.execute_platform_cancel_job(&id);
                }
            }
            KeyCode::Char('C') => {
                if (self.view_mode == ViewMode::Instances) {
                    let instance_name = self
                        .instances
                        .get(self.selected_instance_index)
                        .map(|p| p.id.clone());
                    if let Some(name) = instance_name {
                        self.show_status("Fetching capabilities...", 3000);
                        let client = self.client.clone();
                        let tx = self.task_tx.clone();
                        std::thread::spawn(move || match client.fetch_instance_config_raw(&name) {
                            Ok(content) => {
                                let cap_editor = crate::capabilities::CapabilitiesEditor::new(
                                    name.clone(),
                                    name,
                                    content,
                                );
                                let _ = tx.send(TaskResult::OpenCapabilitiesEditor(cap_editor));
                            }
                            Err(err) => {
                                let _ = tx.send(TaskResult::QuickActionComplete {
                                    status_msg: format!("Error: {}", err),
                                    duration_ms: 4000,
                                    refresh: false,
                                });
                            }
                        });
                    }
                }
            }
            KeyCode::Char('m') => {
                if (self.view_mode == ViewMode::Processes) {
                    self.set_sort_column(SortBy::Mem);
                }
            }
            KeyCode::Char('n') => {
                if (self.view_mode == ViewMode::Processes) {
                    self.set_sort_column(SortBy::Command);
                } else if (self.view_mode == ViewMode::Services) {
                    self.service_sort = ServiceSort::Name;
                    self.service_sort_desc = !self.service_sort_desc;
                    self.update_filtered_services();
                }
            }
            KeyCode::Char('u') => {
                if (self.view_mode == ViewMode::OS && self.is_linux_host()) {
                    self.open_confirm(
                        ConfirmKind::SystemAction {
                            is_upgrade: false,
                            cmd: "apt-get update && apt-get upgrade -y".to_string(),
                        },
                        false,
                    );
                } else if (self.view_mode == ViewMode::Instances)
                    && let Some(instance) = self.instances.get(self.selected_instance_index)
                {
                    let package_name = instance
                        .package
                        .clone()
                        .unwrap_or_else(|| instance.id.clone());
                    self.active_form = Some(ActiveForm::UpdateInstance(UpdateInstanceForm::new(
                        SelectField::new(vec!["(fetching versions...)".to_string()], String::new()),
                    )));
                    self.fetch_package_versions_for_update(&package_name);
                }
            }
            KeyCode::Char('g') => {
                if (self.view_mode == ViewMode::OS && self.is_linux_host()) {
                    self.open_confirm(
                        ConfirmKind::SystemAction {
                            is_upgrade: true,
                            cmd: "do-release-upgrade".to_string(),
                        },
                        false,
                    );
                } else if self.view_mode == ViewMode::Platform
                    && self.platform.active_tab
                        == crate::terminal::views::platform::PlatformTab::Runtimes
                {
                    self.execute_platform_gc(true);
                }
            }
            KeyCode::Char('b') | KeyCode::Char('B') => {
                if self.view_mode == ViewMode::Instances
                    && let Some(instance) = self.instances.get(self.selected_instance_index)
                {
                    let instance_id = instance.id.clone();
                    self.execute_backup_instance(&instance_id);
                }
            }
            KeyCode::Char('i') | KeyCode::Char('l') | KeyCode::Char('L') => {
                let show_podman_warning =
                    self.configured_runtime == "podman" && !self.has_podman && self.is_linux_host();
                if key.code == KeyCode::Char('i')
                    && (self.view_mode == ViewMode::OS || self.view_mode == ViewMode::Instances)
                    && show_podman_warning
                {
                    self.open_confirm(ConfirmKind::InstallTool, false);
                } else if key.code == KeyCode::Char('i')
                    && self.view_mode == ViewMode::Platform
                    && self.platform.active_tab
                        == crate::terminal::views::platform::PlatformTab::Runtimes
                    && let Some(rt) = self
                        .platform
                        .runtimes
                        .get(self.platform.selected_runtime_index)
                {
                    if rt.isolation == "oci" {
                        self.show_status("OCI RUNTIME IS BUILT-IN", 2500);
                    } else {
                        self.platform.pending_confirm = Some(
                            crate::terminal::views::platform::PlatformConfirmDialog::new(
                                crate::terminal::views::platform::PlatformConfirm::InstallRuntime {
                                    isolation: rt.isolation.clone(),
                                },
                                false,
                            ),
                        );
                    }
                } else if self.view_mode == ViewMode::Instances {
                    let instance_name = self
                        .instances
                        .get(self.selected_instance_index)
                        .map(|p| p.id.clone());
                    if let Some(name) = instance_name {
                        let (source, source_str, title) =
                            if self.selected_instance_tab == InstanceTab::AetherLog {
                                (
                                    LogInspectSource::Aether,
                                    "aether",
                                    format!(
                                        "{} — Aether Management Log (aether.log)",
                                        self.format_instance_display_name(&name)
                                    ),
                                )
                            } else {
                                (
                                    LogInspectSource::Instance,
                                    "instance",
                                    format!(
                                        "{} — Process Log (instance.log)",
                                        self.format_instance_display_name(&name)
                                    ),
                                )
                            };
                        self.show_status(&format!("Loading {} logs...", source_str), 3000);
                        let client = self.client.clone();
                        let tx = self.task_tx.clone();
                        std::thread::spawn(move || {
                            let result =
                                client.fetch_instance_logs_with_source(&name, 20000, None, source_str);
                            let _ = tx.send(TaskResult::InstanceLogsLoaded {
                                title,
                                source,
                                result,
                            });
                        });
                    }
                }
            }
            KeyCode::Char('d') => {
                if self.view_mode == ViewMode::Platform
                    && self.platform.active_tab
                        == crate::terminal::views::platform::PlatformTab::Runtimes
                {
                    self.execute_platform_doctor();
                } else if ((self.view_mode == ViewMode::OS || self.view_mode == ViewMode::Instances)
                    && self.is_linux_host())
                {
                    let warning = self.configured_runtime == "podman" && !self.has_podman;
                    if (warning && self.has_docker) {
                        self.open_confirm(ConfirmKind::UseDocker, false);
                    }
                } else if (self.view_mode == ViewMode::Settings) {
                    if (self.settings_focus == SettingsFocus::RegistriesList) {
                        let mut reg_list: Vec<String> =
                            self.npm_registries.keys().cloned().collect();
                        reg_list.sort();
                        if let Some(name) = reg_list.get(self.selected_registry_index) {
                            self.open_confirm(ConfirmKind::DeleteRegistry(name.clone()), false);
                        }
                    } else if (self.settings_focus == SettingsFocus::OrganizationsList) {
                        let mut org_list: Vec<String> =
                            self.npm_organizations.keys().cloned().collect();
                        org_list.sort();
                        if let Some(scope) = org_list.get(self.selected_org_index) {
                            self.open_confirm(ConfirmKind::DeleteOrg(scope.clone()), false);
                        }
                    }
                }
            }
            KeyCode::Char('v') | KeyCode::Char('V') => {
                if (self.view_mode == ViewMode::Instances) {
                    let instance_name = self
                        .instances
                        .get(self.selected_instance_index)
                        .map(|p| p.id.clone());
                    if let Some(name) = instance_name {
                        self.show_status("Fetching pod .env configuration...", 3000);
                        let client = self.client.clone();
                        let tx = self.task_tx.clone();
                        std::thread::spawn(move || {
                            let raw_example = client
                                .fetch_instance_env_example_raw(&name)
                                .unwrap_or_default();
                            match client.fetch_instance_env_raw(&name) {
                                Ok(raw_env) => {
                                    let _ = tx.send(TaskResult::EnvEditorLoaded {
                                        instance_id: name,
                                        raw_env,
                                        raw_example,
                                    });
                                }
                                Err(err) => {
                                    let _ = tx.send(TaskResult::QuickActionComplete {
                                        status_msg: format!("Error: {}", err),
                                        duration_ms: 4000,
                                        refresh: false,
                                    });
                                }
                            }
                        });
                    }
                }
            }
            KeyCode::Char('e') => {
                if (self.view_mode == ViewMode::Instances) {
                    let instance_name = self
                        .instances
                        .get(self.selected_instance_index)
                        .map(|p| p.id.clone());
                    if let Some(name) = instance_name {
                        self.show_status("Fetching pod configuration...", 3000);
                        let client = self.client.clone();
                        let tx = self.task_tx.clone();
                        std::thread::spawn(move || match client.fetch_instance_config_raw(&name) {
                            Ok(content) => {
                                let editor = crate::editor::TextEditor::new(
                                    format!("instances/{}/config.json", name),
                                    content,
                                    "json".to_string(),
                                    true,
                                    Some(name),
                                );
                                let _ = tx.send(TaskResult::OpenTextEditor(editor));
                            }
                            Err(err) => {
                                let _ = tx.send(TaskResult::QuickActionComplete {
                                    status_msg: format!("Error: {}", err),
                                    duration_ms: 4000,
                                    refresh: false,
                                });
                            }
                        });
                    }
                } else if (self.view_mode == ViewMode::Settings && self.active_form.is_none()) {
                    self.active_form = Some(ActiveForm::Settings(SettingsForm::new(
                        SelectField::new(
                            vec!["podman".to_string(), "docker".to_string()],
                            self.configured_runtime.clone(),
                        ),
                        InputField::new(self.api_bind.clone()),
                        InputField::new(self.instances_path.clone()),
                        InputField::new(self.cpu_limit.map(|v| v.to_string()).unwrap_or_default()),
                        InputField::new(self.memory_limit.clone().unwrap_or_default()),
                    )));
                }
            }
            KeyCode::Char('a') => {
                if (self.view_mode == ViewMode::Instances) {
                    self.selected_instance_tab = InstanceTab::AetherLog;
                    self.right_pane_scroll = 0;
                    self.request_state_snapshot_async();
                } else if (self.view_mode == ViewMode::Settings && self.active_form.is_none()) {
                    if (self.settings_focus == SettingsFocus::RegistriesAdd
                        || self.settings_focus == SettingsFocus::RegistriesList)
                    {
                        self.active_form = Some(ActiveForm::Registry(RegistryForm::new(
                            String::new(),
                            "https://".to_string(),
                            String::new(),
                        )));
                    } else if (self.settings_focus == SettingsFocus::OrganizationsAdd
                        || self.settings_focus == SettingsFocus::OrganizationsList)
                    {
                        let mut reg_list: Vec<String> =
                            self.npm_registries.keys().cloned().collect();
                        reg_list.sort();
                        self.active_form = Some(ActiveForm::Org(OrganizationForm::new(
                            String::new(),
                            SelectField::new(reg_list, String::new()),
                        )));
                    }
                }
            }
            KeyCode::Char('f') => {
                if (self.view_mode == ViewMode::Services) {
                    self.service_filter = match (self.service_filter) {
                        ServiceFilter::All => ServiceFilter::Active,
                        ServiceFilter::Active => ServiceFilter::Inactive,
                        ServiceFilter::Inactive => ServiceFilter::All,
                    };
                    self.update_filtered_services();
                }
            }
            KeyCode::Esc => {
                if (!self.filter_query.is_empty()) {
                    self.filter_query.clear();
                    if self.view_mode == ViewMode::Processes {
                        self.selected_index = 0;
                        self.scroll_offset = 0;
                        self.update_filtered_list();
                    }
                }
            }
            KeyCode::Char('q') => {
                return true;
            }
            KeyCode::Enter => {
                if self.view_mode == ViewMode::Processes && self.process_tree_mode {
                    self.toggle_selected_process_branch();
                } else if (self.view_mode == ViewMode::Settings && self.active_form.is_none()) {
                    match self.settings_focus {
                        SettingsFocus::RegistriesList => {
                            let mut list: Vec<(&String, &types::NpmRegistryConfig)> =
                                self.npm_registries.iter().collect();
                            list.sort_by_key(|(k, _)| *k);
                            if (self.selected_registry_index < list.len()) {
                                let (name, cfg) = list[self.selected_registry_index];
                                self.active_form = Some(ActiveForm::Registry(RegistryForm::new(
                                    name.to_string(),
                                    cfg.url.to_string(),
                                    cfg.token.clone().unwrap_or_default(),
                                )));
                            }
                        }
                        SettingsFocus::RegistriesAdd => {
                            self.active_form = Some(ActiveForm::Registry(RegistryForm::new(
                                String::new(),
                                "https://".to_string(),
                                String::new(),
                            )));
                        }
                        SettingsFocus::OrganizationsList => {
                            let mut list: Vec<(&String, &String)> =
                                self.npm_organizations.iter().collect();
                            list.sort_by_key(|(k, _)| *k);
                            if (self.selected_org_index < list.len()) {
                                let (scope, reg_name) = list[self.selected_org_index];
                                let mut registries_list: Vec<String> =
                                    self.npm_registries.keys().cloned().collect();
                                registries_list.sort();
                                self.active_form = Some(ActiveForm::Org(OrganizationForm::new(
                                    scope.to_string(),
                                    SelectField::new(registries_list, reg_name),
                                )));
                            }
                        }
                        SettingsFocus::OrganizationsAdd => {
                            let mut registries_list: Vec<String> =
                                self.npm_registries.keys().cloned().collect();
                            registries_list.sort();
                            self.active_form = Some(ActiveForm::Org(OrganizationForm::new(
                                String::new(),
                                SelectField::new(registries_list, String::new()),
                            )));
                        }
                    }
                }
            }
            KeyCode::Backspace | KeyCode::Delete
                if (self.view_mode == ViewMode::Settings && self.active_form.is_none()) =>
            {
                match self.settings_focus {
                    SettingsFocus::RegistriesList => {
                        let mut list: Vec<(&String, &types::NpmRegistryConfig)> =
                            self.npm_registries.iter().collect();
                        list.sort_by_key(|(k, _)| *k);
                        if (self.selected_registry_index < list.len()) {
                            let (name, _) = list[self.selected_registry_index];
                            self.open_confirm(ConfirmKind::DeleteRegistry(name.to_string()), false);
                        }
                    }
                    SettingsFocus::OrganizationsList => {
                        let mut list: Vec<(&String, &String)> =
                            self.npm_organizations.iter().collect();
                        list.sort_by_key(|(k, _)| *k);
                        if (self.selected_org_index < list.len()) {
                            let (scope, _) = list[self.selected_org_index];
                            self.open_confirm(ConfirmKind::DeleteOrg(scope.to_string()), false);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }

        false
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        self.handle_key_new(key)
    }

    fn execute_confirm_instance_action(&mut self, action: InstanceAction) {
        if let Some(instance) = self.instances.get(self.selected_instance_index) {
            let name = instance.id.clone();
            let pid = instance.pid;

            match (action) {
                InstanceAction::Stop => {
                    let status = instance.status.clone();
                    if status == "STOPPED" {
                        self.show_status(
                            &format!("Instance \"{}\" is already stopped.", name),
                            2000,
                        );
                    } else {
                        self.execute_stop_instance(&name, pid);
                    }
                }
                InstanceAction::Restart => {
                    self.execute_restart_instance(&name, pid);
                }
            }
        }
    }

    fn execute_kill_process(&mut self) {
        if let Some(target) = self.filtered_processes.get(self.selected_index) {
            let pid = target.pid;
            self.show_status(&format!("Sending SIGKILL to PID {}...", pid), 2500);
            let client = self.client.clone();
            let tx = self.task_tx.clone();
            std::thread::spawn(move || {
                let ok = client.send_command("/api/kill", json!({ "pid": pid }));
                let msg = if ok {
                    format!("Successfully sent SIGKILL to PID {}", pid)
                } else {
                    format!("Failed to terminate PID {}", pid)
                };
                let _ = tx.send(TaskResult::QuickActionComplete {
                    status_msg: msg,
                    duration_ms: 2500,
                    refresh: true,
                });
            });
        }
    }

    fn set_sort_column(&mut self, col: SortBy) {
        if (self.sort_by == col) {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_by = col;
            self.sort_desc = true;
        }

        self.sort_processes();
        self.update_filtered_list();
    }
}
