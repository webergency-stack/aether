use std::io::{stdout, Write};
use std::time::{Duration, Instant};
use crossterm::{
    execute,
    event::{Event, KeyCode, KeyEvent, KeyModifiers, MouseEvent, MouseEventKind, MouseButton, EnableMouseCapture, DisableMouseCapture}
};
use serde_json::json;
use crate::types;
use crate::terminal::{TerminalManager, ClickAction, ContextMenu, MenuColor, ContextMenuOption, InstanceAction, InstanceTab, ViewMode, SortBy, SettingsFocus, ServiceSort, ServiceFilter};
use crate::terminal::forms::{
    RegistryForm, OrganizationForm, CreateInstanceForm, UpdateInstanceForm, SettingsForm, FormKeyResult,
    RegistryFormField, OrganizationFormField, CreateInstanceFormField, UpdateInstanceFormField, SettingsFormField,
    ActiveForm, FormField, handle_click_field_generic, Form
};
use crate::terminal::fields::{InputField, SelectField};
use crate::terminal::confirm::{self, ConfirmResult};

impl TerminalManager {
    pub fn execute_click_action( &mut self, action: ClickAction, click_x: usize )
    {
        match action
        {
            ClickAction::SelectView( mode ) => {
                self.view_mode = mode;
                self.scroll_offset = 0;
                self.selected_index = 0;
                let _ = self.fetch_state_snapshot();
            }
            ClickAction::SelectInstanceTab( tab ) => {
                self.selected_instance_tab = tab;
                let _ = self.fetch_state_snapshot();
            }
            ClickAction::SortProcesses( col ) => {
                self.set_sort_column( col );
            }
            ClickAction::SelectProcessRow( idx ) => {
                self.selected_index = idx;
                let _ = self.fetch_state_snapshot();
            }
            ClickAction::SelectInstanceRow( idx ) => {
                self.selected_instance_index = idx;
                let _ = self.fetch_state_snapshot();
            }
            ClickAction::SelectServiceRow( idx ) => {
                self.selected_service_index = idx;
                let _ = self.fetch_state_snapshot();
            }
            ClickAction::SelectCertificateRow( idx ) => {
                self.selected_certificate_index = idx;
            }
            ClickAction::ClickFormField( idx, start_x ) => {
                let mut should_fetch_versions = false;
                if let Some( ref mut active_form ) = self.active_form
                {
                    let already_focused = active_form.active_index() == idx;

                    if let ActiveForm::CreateInstance(f) = active_form {
                        if !already_focused && idx == 1 {
                            let pkg = f.package.value.trim().to_string();
                            if !pkg.is_empty() && Some(&pkg) != f.last_fetched_package.as_ref() {
                                should_fetch_versions = true;
                            }
                        }
                    }

                    match active_form {
                        ActiveForm::Settings(f) => handle_click_field_generic(f, idx, click_x, start_x),
                        ActiveForm::Registry(f) => handle_click_field_generic(f, idx, click_x, start_x),
                        ActiveForm::Org(f) => handle_click_field_generic(f, idx, click_x, start_x),
                        ActiveForm::CreateInstance(f) => handle_click_field_generic(f, idx, click_x, start_x),
                        ActiveForm::UpdateInstance(f) => handle_click_field_generic(f, idx, click_x, start_x),
                        ActiveForm::PortVariables(f) => handle_click_field_generic(f, idx, click_x, start_x),
                    }
                }
                if should_fetch_versions {
                    self.fetch_package_versions_for_form();
                }
            }
            ClickAction::SelectRegistryRow( idx ) => {
                self.settings_focus = SettingsFocus::RegistriesList;
                self.selected_registry_index = idx;
            }
            ClickAction::SelectOrgRow( idx ) => {
                self.settings_focus = SettingsFocus::OrganizationsList;
                self.selected_org_index = idx;
            }
            ClickAction::EditRegistryRow( idx ) => {
                self.settings_focus = SettingsFocus::RegistriesList;
                self.selected_registry_index = idx;
                let mut list: Vec<(&String, &types::NpmRegistryConfig)> = self.npm_registries.iter().collect();
                list.sort_by_key( |(k, _)| *k );
                if idx < list.len()
                {
                    let (name, cfg) = list[idx];
                    self.active_form = Some( ActiveForm::Registry( RegistryForm {
                        name: InputField::new( name.to_string() ),
                        url: InputField::new( cfg.url.to_string() ),
                        token: InputField::new( cfg.token.clone().unwrap_or_default() ),
                        active_field: RegistryFormField::Name,
                    }));
                }
            }
            ClickAction::EditOrgRow( idx ) => {
                self.settings_focus = SettingsFocus::OrganizationsList;
                self.selected_org_index = idx;
                let mut list: Vec<(&String, &String)> = self.npm_organizations.iter().collect();
                list.sort_by_key( |(k, _)| *k );
                if idx < list.len()
                {
                    let (scope, reg_name) = list[idx];
                    let mut registries_list: Vec<String> = self.npm_registries.keys().cloned().collect();
                    registries_list.sort();
                    self.active_form = Some( ActiveForm::Org( OrganizationForm {
                        scope: InputField::new( scope.to_string() ),
                        registry_name: SelectField::new( registries_list, reg_name.to_string() ),
                        active_field: OrganizationFormField::Scope,
                    }));
                }
            }
            ClickAction::ClickAddRegistry => {
                self.settings_focus = SettingsFocus::RegistriesAdd;
                self.active_form = Some( ActiveForm::Registry( RegistryForm {
                    name: InputField::new( String::new() ),
                    url: InputField::new( "https://".to_string() ),
                    token: InputField::new( String::new() ),
                    active_field: RegistryFormField::Name,
                }));
            }
            ClickAction::ClickAddOrg => {
                self.settings_focus = SettingsFocus::OrganizationsAdd;
                let mut registries_list: Vec<String> = self.npm_registries.keys().cloned().collect();
                registries_list.sort();
                self.active_form = Some( ActiveForm::Org( OrganizationForm {
                    scope: InputField::new( String::new() ),
                    registry_name: SelectField::new( registries_list, String::new() ),
                    active_field: OrganizationFormField::Scope,
                }));
            }
            ClickAction::ConfirmInstance( yes ) => {
                if let Some( action ) = self.confirm_instance_action
                {
                    if yes
                    {
                        self.execute_confirm_instance_action( action );
                    }
                    self.confirm_instance_action = None;
                }
            }
            ClickAction::ConfirmCertbotPrompt( yes ) => {
                if let Some(mut prompt) = self.certbot_prompt.clone() {
                    let domain = prompt.domains[prompt.current_domain_idx].clone();
                    prompt.approvals.insert(domain, yes);
                    prompt.current_domain_idx += 1;
                    if prompt.current_domain_idx < prompt.domains.len() {
                        self.certbot_prompt = Some(prompt);
                    } else {
                        self.execute_start_instance_with_approvals(&prompt.instance_id, &prompt.image, &prompt.command, Some(prompt.approvals));
                        self.certbot_prompt = None;
                    }
                }
            }
            ClickAction::ConfirmKill( yes ) => {
                if yes
                {
                    self.execute_kill_process();
                }
                self.is_confirm_kill = false;
            }
            ClickAction::ConfirmSystem( yes ) => {
                if let Some(( _is_upgrade, ref cmd )) = self.confirm_system_action.clone()
                {
                    if yes
                    {
                        self.execute_system_command( cmd.clone() );
                    }
                }
                self.confirm_system_action = None;
            }
            ClickAction::ConfirmInstall( yes ) => {
                if yes
                {
                    self.install_container_tool();
                }
                self.confirm_install_tool = None;
            }
            ClickAction::ConfirmUseDocker( yes ) => {
                if yes
                {
                    self.select_use_docker();
                }
                self.confirm_use_docker = None;
            }
            ClickAction::ConfirmDeleteRegistry( yes ) => {
                if let Some( ref name ) = self.confirm_delete_registry.clone()
                {
                    if yes
                    {
                        self.execute_delete_registry( name );
                    }
                }
                self.confirm_delete_registry = None;
            }
            ClickAction::ConfirmDeleteOrg( yes ) => {
                if let Some( ref scope ) = self.confirm_delete_org.clone()
                {
                    if yes
                    {
                        self.execute_delete_organization( scope );
                    }
                }
                self.confirm_delete_org = None;
            }
            ClickAction::ConfirmStopService( yes ) => {
                if let Some( ref name ) = self.confirm_stop_service.clone()
                {
                    if yes
                    {
                        self.execute_service_command( "stop", name );
                    }
                }
                self.confirm_stop_service = None;
            }
            ClickAction::ConfirmRestartService( yes ) => {
                if let Some( ref name ) = self.confirm_restart_service.clone()
                {
                    if yes
                    {
                        self.execute_service_command( "restart", name );
                    }
                }
                self.confirm_restart_service = None;
            }
            ClickAction::FormSubmitActive => {
                if let Some( form ) = self.active_form.take()
                {
                    match form {
                        ActiveForm::Settings(settings) => self.execute_save_config(&settings),
                        ActiveForm::Registry(registry) => self.execute_save_registry(&registry),
                        ActiveForm::Org(org) => self.execute_save_organization(&org),
                        ActiveForm::CreateInstance(create) => self.execute_create_instance(&create),
                        ActiveForm::UpdateInstance(update) => {
                            if let Some(instance) = self.instances.get(self.selected_instance_index) {
                                let name = instance.id.clone();
                                let version = update.version.value();
                                self.execute_update_instance(&name, &version);
                            }
                        }
                        ActiveForm::PortVariables(vars) => self.submit_port_variables(vars),
                    }
                }
            }
            ClickAction::FormCancelActive => {
                if let Some(ActiveForm::PortVariables(vars)) = self.active_form.take() {
                    self.continue_to_env_editor(&vars.instance_id);
                }
                self.active_form = None;
            }
            ClickAction::ConfirmRemoveInstance( yes ) => {
                if let Some( ref name ) = self.confirm_remove_instance.clone()
                {
                    if yes {
                        self.execute_remove_instance( name );
                    }
                    self.confirm_remove_instance = None;
                }
            }
            ClickAction::ConfirmClearCertificate( yes ) => {
                if let Some( ref name ) = self.confirm_clear_certificate.clone()
                {
                    if yes {
                        self.execute_clear_certificate( name );
                    }
                    self.confirm_clear_certificate = None;
                }
            }
            ClickAction::ConfirmStartNewInstance( yes ) => {
                if let Some( instance_id ) = self.confirm_start_new_instance.take()
                {
                    if yes {
                        let _ = self.update_data();
                        self.execute_start_instance( &instance_id );
                        self.send_daemon_command("/api/instance/enable", serde_json::json!({ "id": instance_id }));
                    } else {
                        self.send_daemon_command("/api/instance/disable", serde_json::json!({ "id": instance_id }));
                        self.show_status("INSTANCE CREATED BUT NOT STARTED.", 3000);
                    }
                }
            }
            ClickAction::SelectDropdownOption( idx ) => {
                if let Some( ref mut active_form ) = self.active_form
                {
                    let count = active_form.field_count();
                    for i in 0..count {
                        if let FormField::Select(ref mut select) = active_form.field_at_mut(i) {
                            if select.is_open {
                                select.selected_idx = idx;
                                select.active_idx = idx;
                                select.is_open = false;
                                break;
                            }
                        }
                    }
                }
            }
             ClickAction::ContextMenuOption( idx ) => {
                if let Some( menu ) = self.context_menu.take()
                {
                    self.execute_context_menu_option( menu, idx );
                }
            }
        }
    }

    pub fn execute_right_click_action( &mut self, action: ClickAction, mouse_x: usize, mouse_y: usize )
    {
        match action
        {
            ClickAction::SelectServiceRow( idx ) => {
                if let Some( service ) = self.filtered_services.get( idx )
                {
                    self.selected_service_index = idx;
                    let name = service.name.clone();
                    let start_name = name.clone();
                    let restart_name = name.clone();
                    let stop_name = name.clone();

                    self.context_menu = Some( ContextMenu {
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
                                    mgr.confirm_restart_service = Some(restart_name.clone());
                                    mgr.confirm_restart_service_yes = false;
                                }),
                            },
                            ContextMenuOption {
                                label: "Stop".to_string(),
                                color: MenuColor::Red,
                                callback: Box::new(move |mgr| {
                                    mgr.confirm_stop_service = Some(stop_name.clone());
                                    mgr.confirm_stop_service_yes = false;
                                }),
                            },
                        ],
                        selected_idx: 0,
                    });
                }
            }
            ClickAction::SelectRegistryRow( idx ) => {
                let mut reg_list: Vec<(&String, &types::NpmRegistryConfig)> = self.npm_registries.iter().collect();
                reg_list.sort_by_key(|(k, _)| *k);
                if idx < reg_list.len() {
                    let (name, _) = reg_list[idx];
                    self.selected_registry_index = idx;
                    self.settings_focus = SettingsFocus::RegistriesList;
                    let registry_name = name.clone();

                    self.context_menu = Some( ContextMenu {
                        x: mouse_x,
                        y: mouse_y,
                        options: vec![
                            ContextMenuOption {
                                label: "Edit".to_string(),
                                color: MenuColor::Normal,
                                callback: Box::new(move |mgr| {
                                    let sel_idx = mgr.selected_registry_index;
                                    mgr.execute_click_action(ClickAction::EditRegistryRow(sel_idx), 0);
                                }),
                            },
                            ContextMenuOption {
                                label: "Delete".to_string(),
                                color: MenuColor::Red,
                                callback: Box::new(move |mgr| {
                                    mgr.confirm_delete_registry = Some(registry_name.clone());
                                    mgr.confirm_delete_registry_yes = false;
                                }),
                            },
                        ],
                        selected_idx: 0,
                    });
                }
            }
            ClickAction::SelectOrgRow( idx ) => {
                let mut org_list: Vec<(&String, &String)> = self.npm_organizations.iter().collect();
                org_list.sort_by_key(|(k, _)| *k);
                if idx < org_list.len() {
                    let (scope, _) = org_list[idx];
                    self.selected_org_index = idx;
                    self.settings_focus = SettingsFocus::OrganizationsList;
                    let scope_name = scope.clone();

                    self.context_menu = Some( ContextMenu {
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
                                    mgr.confirm_delete_org = Some(scope_name.clone());
                                    mgr.confirm_delete_org_yes = false;
                                }),
                            },
                        ],
                        selected_idx: 0,
                    });
                }
            }
            ClickAction::SelectInstanceRow( idx ) => {
                if let Some( instance ) = self.instances.get( idx )
                {
                    self.selected_instance_index = idx;
                    let name = instance.id.clone();
                    let is_running = instance.status == "RUNNING";

                    let mut options = Vec::new();

                    if is_running {
                        options.push(ContextMenuOption {
                            label: "Stop".to_string(),
                            color: MenuColor::Red,
                            callback: Box::new(move |mgr| {
                                mgr.confirm_instance_action = Some( InstanceAction::Stop );
                                mgr.confirm_instance_yes = false;
                            }),
                        });

                        options.push(ContextMenuOption {
                            label: "Restart".to_string(),
                            color: MenuColor::Yellow,
                            callback: Box::new(move |mgr| {
                                mgr.confirm_instance_action = Some( InstanceAction::Restart );
                                mgr.confirm_instance_yes = false;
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
                            let package_name = update_instance.package.clone().unwrap_or_else(|| update_instance.id.clone());
                            mgr.active_form = Some( ActiveForm::UpdateInstance( UpdateInstanceForm {
                                 version: SelectField::new( vec![ "(fetching versions...)".to_string() ], String::new() ),
                                 active_field: UpdateInstanceFormField::Version,
                             }));
                            mgr.fetch_package_versions_for_update(&package_name);
                        }),
                    });

                    let remove_name = name.clone();
                    options.push(ContextMenuOption {
                        label: "Remove".to_string(),
                        color: MenuColor::Red,
                        callback: Box::new(move |mgr| {
                            mgr.confirm_remove_instance = Some( remove_name.clone() );
                            mgr.confirm_remove_instance_yes = false;
                        }),
                    });

                    self.context_menu = Some( ContextMenu {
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

    fn execute_context_menu_option( &mut self, menu: ContextMenu, idx: usize )
    {
        if idx < menu.options.len() {
            (menu.options[idx].callback)(self);
        }
    }

    fn execute_service_command( &mut self, action_str: &str, name: &str )
    {
        self.show_status( &format!( "Executing service {} on \"{}\"...", action_str, name ), 4000 );
        self.render();

        let success = self.send_daemon_command(
            &format!( "/api/service/{}", action_str ),
            json!({ "name": name })
        );

        if success
        {
            self.show_status( &format!( "Successfully executed {} on service \"{}\"", action_str, name ), 3000 );
        }
        else
        {
            self.show_status( &format!( "Failed to execute {} on service \"{}\"", action_str, name ), 4000 );
        }
        let _ = self.update_data();
    }

    pub fn execute_double_click_action( &mut self, action: ClickAction, click_x: usize )
    {
        match action
        {
            ClickAction::SelectProcessRow( idx ) => {
                self.selected_index = idx;
            }
            ClickAction::SelectInstanceRow( idx ) => {
                self.selected_instance_index = idx;
                if let Some( instance ) = self.instances.get( idx )
                {
                    let name = instance.id.clone();
                    
                    if instance.status == "RUNNING"
                    {
                        self.confirm_instance_action = Some( InstanceAction::Restart );
                        self.confirm_instance_yes = false;
                    }
                    else
                    {
                        self.execute_start_instance(&name);
                    }
                }
            }
            ClickAction::SelectRegistryRow( idx ) => {
                self.execute_click_action( ClickAction::EditRegistryRow( idx ), click_x );
            }
            ClickAction::SelectOrgRow( idx ) => {
                self.execute_click_action( ClickAction::EditOrgRow( idx ), click_x );
            }
            other => {
                self.execute_click_action( other, click_x );
            }
        }
    }

    pub fn handle_event( &mut self, event: Event ) -> bool
    {
        if self.editor_state.is_some() {
            if let Event::Key( key ) = event {
                let mut editor = self.editor_state.take().unwrap();
                let exit_editor = editor.handle_key(key, &self.client);
                if !exit_editor {
                    self.editor_state = Some(editor);
                } else {
                    let _ = self.update_data();
                    if editor.file_type == "env" {
                        if let Some(id) = editor.pod_id {
                            self.check_port_variables_and_continue(&id);
                        }
                    }
                }
            }
            return false;
        }

        if self.capabilities_state.is_some() {
            if let Event::Key( key ) = event {
                let mut cap_editor = self.capabilities_state.take().unwrap();
                let exit_cap = cap_editor.handle_key(key, &self.client);
                if !exit_cap {
                    self.capabilities_state = Some(cap_editor);
                } else {
                    let _ = self.update_data();
                }
            }
            return false;
        }

        match event
        {
            Event::Key( key ) => self.handle_key( key ),
            Event::Mouse( mouse ) => self.handle_mouse( mouse ),
            Event::Resize( w, h ) => {
                self.terminal_width = w;
                self.terminal_height = h;
                self.force_full_redraw = true;
                print!( "\x1b[2J\x1b[H" );
                let _ = stdout().flush();
                false
            }
            _ => false,
        }
    }

    pub fn handle_mouse( &mut self, mouse: MouseEvent ) -> bool
    {
        let x = mouse.column as usize;
        let y = mouse.row as usize;

        let mut dismiss_menu = false;
        if let Some( ref menu ) = self.context_menu
        {
            let max_opt_len = menu.options.iter().map(|o| o.label.len()).max().unwrap_or(0);
            let menu_w = max_opt_len + 4;
            let menu_h = menu.options.len() + 2;
            let draw_x = menu.x.min( self.terminal_width as usize - menu_w );
            let draw_y = menu.y.min( self.terminal_height as usize - menu_h );

            if mouse.kind == MouseEventKind::Down( MouseButton::Left )
            {
                if !(x >= draw_x && x < draw_x + menu_w && y >= draw_y && y < draw_y + menu_h)
                {
                    dismiss_menu = true;
                }
            }
            else if mouse.kind == MouseEventKind::Down( MouseButton::Right )
            {
                let inside_menu = x >= draw_x && x < draw_x + menu_w && y >= draw_y && y < draw_y + menu_h;
                if !inside_menu {
                    self.context_menu = None;
                } else {
                    dismiss_menu = true;
                }
            }
        }
        if dismiss_menu {
            self.context_menu = None;
            return false;
        }

        match mouse.kind
        {
            MouseEventKind::Down( MouseButton::Left ) => {
                let mut dismiss_click = false;
                if let Some( ref menu ) = self.context_menu
                {
                    let max_opt_len = menu.options.iter().map(|o| o.label.len()).max().unwrap_or(0);
                    let menu_w = max_opt_len + 4;
                    let menu_h = menu.options.len() + 2;
                    let draw_x = menu.x.min(self.terminal_width as usize - menu_w);
                    let draw_y = menu.y.min(self.terminal_height as usize - menu_h);
                    
                    let inside_menu = x >= draw_x && x < draw_x + menu_w && y >= draw_y && y < draw_y + menu_h;
                    if !inside_menu
                    {
                        dismiss_click = true;
                    }
                }
                if dismiss_click
                {
                    self.context_menu = None;
                    return false;
                }

                let mut dropdown_open = false;
                if let Some( ref mut active_form ) = self.active_form
                {
                    let count = active_form.field_count();
                    for i in 0..count {
                        if let FormField::Select(ref select) = active_form.field_at_mut(i) {
                            if select.is_open {
                                dropdown_open = true;
                                break;
                            }
                        }
                    }
                }

                let clicked_region = self.touch_regions.iter()
                    .filter(|r| r.bounds_x.contains(&x) && r.bounds_y.contains(&y))
                    .max_by_key(|r| r.z_index)
                    .cloned();

                if dropdown_open
                {
                    if let Some( ref region ) = clicked_region
                    {
                        match region.action
                        {
                            ClickAction::SelectDropdownOption( _ ) => {
                                self.execute_click_action( region.action.clone(), x );
                            }
                            _ => {
                                if let Some( ref mut active_form ) = self.active_form {
                                    let count = active_form.field_count();
                                    for i in 0..count {
                                        if let FormField::Select(ref mut select) = active_form.field_at_mut(i) {
                                            select.is_open = false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    else
                    {
                        if let Some( ref mut active_form ) = self.active_form {
                            let count = active_form.field_count();
                            for i in 0..count {
                                if let FormField::Select(ref mut select) = active_form.field_at_mut(i) {
                                    select.is_open = false;
                                }
                            }
                        }
                    }
                    return false;
                }

                if let Some(region) = clicked_region
                {
                    let is_double_click = if let Some(last_time) = self.last_click_time
                    {
                        if let Some(last_pos) = self.last_click_pos
                        {
                            last_pos == (x, y) && last_time.elapsed() < Duration::from_millis( 400 )
                        }
                        else
                        {
                            false
                        }
                    }
                    else
                    {
                        false
                    };

                    self.last_click_time = Some(Instant::now());
                    self.last_click_pos = Some((x, y));

                    if is_double_click
                    {
                        self.execute_double_click_action(region.action, x);
                    }
                    else
                    {
                        self.execute_click_action(region.action, x);
                    }
                }
            }
            MouseEventKind::Down( MouseButton::Right ) => {
                let clicked_region = self.touch_regions.iter()
                    .filter(|r| r.bounds_x.contains(&x) && r.bounds_y.contains(&y))
                    .max_by_key(|r| r.z_index)
                    .cloned();

                if let Some(region) = clicked_region
                {
                    self.execute_right_click_action(region.action, x, y);
                }
            }
            _ => {}
        }

        false
    }

    fn navigate_up( &mut self )
    {
        if( self.view_mode == ViewMode::Instances )
        {
            if( self.selected_instance_index > 0 )
            {
                self.selected_instance_index -= 1;
            }
        }
        else if( self.view_mode == ViewMode::Services )
        {
            if( self.selected_service_index > 0 )
            {
                self.selected_service_index -= 1;
            }
        }
        else if( self.view_mode == ViewMode::Settings )
        {
            self.handle_settings_up();
        }
        else if( self.view_mode == ViewMode::Certificates )
        {
            if( self.selected_certificate_index > 0 )
            {
                self.selected_certificate_index -= 1;
            }
        }
        else
        {
            if( self.selected_index > 0 )
            {
                self.selected_index -= 1;
            }
        }
    }

    fn navigate_down( &mut self )
    {
        if( self.view_mode == ViewMode::Instances )
        {
            if( self.selected_instance_index + 1 < self.instances.len() )
            {
                self.selected_instance_index += 1;
            }
        }
        else if( self.view_mode == ViewMode::Services )
        {
            if( self.selected_service_index + 1 < self.filtered_services.len() )
            {
                self.selected_service_index += 1;
            }
        }
        else if( self.view_mode == ViewMode::Settings )
        {
            self.handle_settings_down();
        }
        else if( self.view_mode == ViewMode::Certificates )
        {
            if( self.selected_certificate_index + 1 < self.certificates.len() )
            {
                self.selected_certificate_index += 1;
            }
        }
        else
        {
            if( self.selected_index + 1 < self.filtered_processes.len() )
            {
                self.selected_index += 1;
            }
        }
    }

    fn handle_key_new( &mut self, key: KeyEvent ) -> bool
    {
        if( key.modifiers.contains( KeyModifiers::CONTROL ) && key.code == KeyCode::Char( 'c' ))
        {
            return true;
        }

        if( key.modifiers.contains( KeyModifiers::CONTROL ) && key.code == KeyCode::Char( 'l' ))
        {
            self.force_full_redraw = true;
            print!( "\x1b[2J\x1b[H" );
            let _ = stdout().flush();
            return false;
        }

        if self.view_mode == ViewMode::LogInspect {
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                let _ = execute!(std::io::stdout(), DisableMouseCapture);
                return true;
            }

            // A. Search Input Mode
            if self.is_inspect_search_mode {
                match key.code {
                    KeyCode::Esc => {
                        self.is_inspect_search_mode = false;
                        self.inspect_search_query.clear();
                        self.inspect_search_results.clear();
                        self.inspect_search_index = 0;
                    }
                    KeyCode::Enter => {
                        self.is_inspect_search_mode = false;
                        self.run_inspect_search();
                    }
                    KeyCode::Backspace => {
                        self.inspect_search_query.pop();
                    }
                    KeyCode::Char(c) => {
                        self.inspect_search_query.push(c);
                    }
                    _ => {}
                }
                return false;
            }

            // B. Date Dialog Mode
            if let Some(mut text) = self.inspect_date_dialog.take() {
                match key.code {
                    KeyCode::Esc => {
                        self.inspect_date_dialog = None;
                        self.inspect_date_format_msg.clear();
                    }
                    KeyCode::Enter => {
                        if self.navigate_to_inspect_date(&text) {
                            self.inspect_date_dialog = None;
                            self.inspect_date_format_msg.clear();
                        } else {
                            self.inspect_date_format_msg = "Format error / Date not found".to_string();
                            self.inspect_date_dialog = Some(text);
                        }
                    }
                    KeyCode::Backspace => {
                        text.pop();
                        self.inspect_date_dialog = Some(text);
                    }
                    KeyCode::Char(c) => {
                        text.push(c);
                        self.inspect_date_dialog = Some(text);
                    }
                    _ => {
                        self.inspect_date_dialog = Some(text);
                    }
                }
                return false;
            }

            // C. Normal Navigation Mode inside Log Inspect
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    let _ = execute!(std::io::stdout(), EnableMouseCapture);
                    self.view_mode = ViewMode::Instances;
                    self.inspect_log_lines.clear();
                    self.inspect_scroll_offset = 0;
                    self.inspect_search_query.clear();
                    self.inspect_search_results.clear();
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    let view_height = self.terminal_height.saturating_sub(2) as usize;
                    let max_scroll = self.inspect_log_lines.len().saturating_sub(view_height);
                    if self.inspect_scroll_offset < max_scroll {
                        self.inspect_scroll_offset += 1;
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if self.inspect_scroll_offset > 0 {
                        self.inspect_scroll_offset -= 1;
                    }
                }
                KeyCode::PageUp => {
                    let view_height = self.terminal_height.saturating_sub(2) as usize;
                    let max_scroll = self.inspect_log_lines.len().saturating_sub(view_height);
                    self.inspect_scroll_offset = (self.inspect_scroll_offset + view_height).min(max_scroll);
                }
                KeyCode::PageDown => {
                    let view_height = self.terminal_height.saturating_sub(2) as usize;
                    self.inspect_scroll_offset = self.inspect_scroll_offset.saturating_sub(view_height);
                }
                KeyCode::Char('/') => {
                    self.is_inspect_search_mode = true;
                    self.inspect_search_query.clear();
                    self.inspect_search_results.clear();
                    self.inspect_search_index = 0;
                }
                KeyCode::Char('n') => {
                    if !self.inspect_search_results.is_empty() {
                        self.inspect_search_index = (self.inspect_search_index + 1) % self.inspect_search_results.len();
                        self.scroll_to_inspect_line(self.inspect_search_results[self.inspect_search_index]);
                    }
                }
                KeyCode::Char('N') => {
                    if !self.inspect_search_results.is_empty() {
                        if self.inspect_search_index > 0 {
                            self.inspect_search_index -= 1;
                        } else {
                            self.inspect_search_index = self.inspect_search_results.len() - 1;
                        }
                        self.scroll_to_inspect_line(self.inspect_search_results[self.inspect_search_index]);
                    }
                }
                KeyCode::Char('t') => {
                    self.open_inspect_date_dialog();
                }
                _ => {}
            }
            return false;
        }

        if let Some( ref mut menu ) = self.context_menu
        {
            match key.code
            {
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
                        self.execute_context_menu_option( menu_taken, idx );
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

        // 1. Confirmation Modals
        if let Some(( _is_upgrade, ref cmd )) = self.confirm_system_action
        {
            let mut yes = self.confirm_system_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    let cmd_clone = cmd.clone();
                    self.confirm_system_action = None;
                    self.execute_system_command( cmd_clone );
                }
                ConfirmResult::Dismiss => {
                    self.confirm_system_action = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_system_yes = yes;
            return false;
        }

        if let Some( ref name ) = self.confirm_stop_service
        {
            let mut yes = self.confirm_stop_service_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    let name_clone = name.clone();
                    self.confirm_stop_service = None;
                    self.execute_service_command( "stop", &name_clone );
                }
                ConfirmResult::Dismiss => {
                    self.confirm_stop_service = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_stop_service_yes = yes;
            return false;
        }

        if let Some( ref name ) = self.confirm_restart_service
        {
            let mut yes = self.confirm_restart_service_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    let name_clone = name.clone();
                    self.confirm_restart_service = None;
                    self.execute_service_command( "restart", &name_clone );
                }
                ConfirmResult::Dismiss => {
                    self.confirm_restart_service = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_restart_service_yes = yes;
            return false;
        }

        if let Some( ref name ) = self.confirm_delete_registry
        {
            let mut yes = self.confirm_delete_registry_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    let name_clone = name.clone();
                    self.confirm_delete_registry = None;
                    self.execute_delete_registry( &name_clone );
                }
                ConfirmResult::Dismiss => {
                    self.confirm_delete_registry = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_delete_registry_yes = yes;
            return false;
        }

        if let Some( ref scope ) = self.confirm_delete_org
        {
            let mut yes = self.confirm_delete_org_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    let scope_clone = scope.clone();
                    self.confirm_delete_org = None;
                    self.execute_delete_organization( &scope_clone );
                }
                ConfirmResult::Dismiss => {
                    self.confirm_delete_org = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_delete_org_yes = yes;
            return false;
        }

        if let Some( _ ) = self.confirm_install_tool
        {
            let mut yes = self.confirm_install_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    self.confirm_install_tool = None;
                    self.install_container_tool();
                }
                ConfirmResult::Dismiss => {
                    self.confirm_install_tool = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_install_yes = yes;
            return false;
        }

        if let Some( _ ) = self.confirm_use_docker
        {
            let mut yes = self.confirm_use_docker_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    self.confirm_use_docker = None;
                    self.select_use_docker();
                }
                ConfirmResult::Dismiss => {
                    self.confirm_use_docker = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_use_docker_yes = yes;
            return false;
        }

        if let Some( action ) = self.confirm_instance_action
        {
            let mut yes = self.confirm_instance_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    self.execute_confirm_instance_action( action );
                    self.confirm_instance_action = None;
                }
                ConfirmResult::Dismiss => {
                    self.confirm_instance_action = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_instance_yes = yes;
            return false;
        }

        if let Some(mut prompt) = self.certbot_prompt.clone()
        {
            if key.code == KeyCode::Esc {
                if let Some(inst) = self.instances.iter_mut().find(|p| p.id == prompt.instance_id) {
                    if inst.status == "STARTING" {
                        inst.status = "STOPPED".to_string();
                    }
                }
                self.certbot_prompt = None;
                return false;
            }
            let mut yes = self.certbot_prompt_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    let domain = prompt.domains[prompt.current_domain_idx].clone();
                    prompt.approvals.insert(domain, true);
                    prompt.current_domain_idx += 1;
                    if prompt.current_domain_idx < prompt.domains.len() {
                        self.certbot_prompt = Some(prompt);
                    } else {
                        self.execute_start_instance_with_approvals(&prompt.instance_id, &prompt.image, &prompt.command, Some(prompt.approvals));
                        self.certbot_prompt = None;
                    }
                }
                ConfirmResult::Dismiss => {
                    let domain = prompt.domains[prompt.current_domain_idx].clone();
                    prompt.approvals.insert(domain, false);
                    prompt.current_domain_idx += 1;
                    if prompt.current_domain_idx < prompt.domains.len() {
                        self.certbot_prompt = Some(prompt);
                    } else {
                        self.execute_start_instance_with_approvals(&prompt.instance_id, &prompt.image, &prompt.command, Some(prompt.approvals));
                        self.certbot_prompt = None;
                    }
                }
                ConfirmResult::None => {}
            }
            self.certbot_prompt_yes = yes;
            return false;
        }

        if let Some( name ) = self.confirm_clear_certificate.clone()
        {
            let mut yes = self.confirm_clear_certificate_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    self.execute_clear_certificate( &name );
                    self.confirm_clear_certificate = None;
                }
                ConfirmResult::Dismiss => {
                    self.confirm_clear_certificate = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_clear_certificate_yes = yes;
            return false;
        }

        if let Some( name ) = self.confirm_remove_instance.clone()
        {
            let mut yes = self.confirm_remove_instance_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    self.execute_remove_instance( &name );
                    self.confirm_remove_instance = None;
                }
                ConfirmResult::Dismiss => {
                    self.confirm_remove_instance = None;
                }
                ConfirmResult::None => {}
            }
            self.confirm_remove_instance_yes = yes;
            return false;
        }

        if let Some( instance_id ) = self.confirm_start_new_instance.clone()
        {
            let mut yes = self.confirm_start_new_instance_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    self.confirm_start_new_instance = None;
                    let _ = self.update_data();
                    self.execute_start_instance( &instance_id );
                    self.send_daemon_command("/api/instance/enable", serde_json::json!({ "id": instance_id }));
                }
                ConfirmResult::Dismiss => {
                    self.confirm_start_new_instance = None;
                    self.send_daemon_command("/api/instance/disable", serde_json::json!({ "id": instance_id }));
                    self.show_status("INSTANCE CREATED BUT NOT STARTED.", 3000);
                }
                ConfirmResult::None => {}
            }
            self.confirm_start_new_instance_yes = yes;
            return false;
        }

        if( self.is_confirm_kill )
        {
            let mut yes = self.confirm_kill_yes;
            match confirm::handle_confirm_key( key.code, &mut yes )
            {
                ConfirmResult::Yes => {
                    self.execute_kill_process();
                    self.is_confirm_kill = false;
                }
                ConfirmResult::Dismiss => {
                    self.is_confirm_kill = false;
                }
                ConfirmResult::None => {}
            }
            self.confirm_kill_yes = yes;
            return false;
        }

        // 2. Form Input Fields
        if let Some( ref mut form ) = self.active_form
        {
            let mut should_fetch_versions = false;
            let mut pkg_name = None;

            if let ActiveForm::CreateInstance(f) = form {
                if f.active_field == CreateInstanceFormField::Package {
                    pkg_name = Some(f.package.value.trim().to_string());
                }
            }

            match form.handle_key( key )
            {
                FormKeyResult::Consumed => {
                    if let ActiveForm::CreateInstance(f) = form {
                        if f.active_field == CreateInstanceFormField::Version {
                            if let Some(ref name) = pkg_name {
                                if !name.is_empty() && Some(name) != f.last_fetched_package.as_ref() {
                                    should_fetch_versions = true;
                                }
                            }
                        }
                    }
                }
                FormKeyResult::Submit( f ) => {
                    self.active_form = None;
                    match f {
                        ActiveForm::Settings(settings) => self.execute_save_config(&settings),
                        ActiveForm::Registry(registry) => self.execute_save_registry(&registry),
                        ActiveForm::Org(org) => self.execute_save_organization(&org),
                        ActiveForm::CreateInstance(create) => self.execute_create_instance(&create),
                        ActiveForm::UpdateInstance(update) => {
                            if let Some(instance) = self.instances.get(self.selected_instance_index) {
                                let name = instance.id.clone();
                                let version = update.version.value();
                                self.execute_update_instance(&name, &version);
                            }
                        }
                        ActiveForm::PortVariables(vars) => self.submit_port_variables(vars),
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
        if( self.is_filter_mode )
        {
            match( key.code )
            {
                KeyCode::Esc => {
                    self.is_filter_mode = false;
                    self.filter_query.clear();
                    self.selected_index = 0;
                    self.scroll_offset = 0;
                    self.update_filtered_list();
                }
                KeyCode::Enter => {
                    self.is_filter_mode = false;
                }
                KeyCode::Backspace => {
                    self.filter_query.pop();
                    self.selected_index = 0;
                    self.scroll_offset = 0;
                    self.update_filtered_list();
                }
                KeyCode::Char( c ) => {
                    self.filter_query.push( c );
                    self.selected_index = 0;
                    self.scroll_offset = 0;
                    self.update_filtered_list();
                }
                _ => {}
            }

            return false;
        }

        // 4. Default Key Actions
        match( key.code )
        {
            KeyCode::Left | KeyCode::Right => {
                if( self.view_mode == ViewMode::Settings && self.active_form.is_none() )
                {
                    self.settings_focus = match self.settings_focus {
                        SettingsFocus::RegistriesList | SettingsFocus::RegistriesAdd => SettingsFocus::OrganizationsAdd,
                        SettingsFocus::OrganizationsList | SettingsFocus::OrganizationsAdd => SettingsFocus::RegistriesAdd,
                    };
                }
            }
            KeyCode::Up | KeyCode::Char( 'k' ) => {
                // Char 'k' only navigates if we are in Instances or Services.
                // In processes/host mode, Char 'k' is mapped to Process Kill.
                if key.code == KeyCode::Char( 'k' ) && self.view_mode == ViewMode::Processes
                {
                    if( !self.filtered_processes.is_empty() )
                    {
                        self.is_confirm_kill = true;
                        self.confirm_kill_yes = false;
                    }
                }
                else
                {
                    self.navigate_up();
                }
            }
            KeyCode::Down | KeyCode::Char( 'j' ) => {
                self.navigate_down();
            }
            KeyCode::Tab => {
                self.view_mode = match( self.view_mode )
                {
                    ViewMode::Processes => ViewMode::Instances,
                    ViewMode::Instances => ViewMode::Services,
                    ViewMode::Services => ViewMode::OS,
                    ViewMode::OS => ViewMode::Settings,
                    ViewMode::Settings => ViewMode::Certificates,
                    ViewMode::Certificates => ViewMode::Processes,
                    ViewMode::LogInspect => ViewMode::LogInspect
                };
                let _ = self.fetch_state_snapshot();
            }
            KeyCode::BackTab => {
                self.view_mode = match( self.view_mode )
                {
                    ViewMode::Processes => ViewMode::Certificates,
                    ViewMode::Instances => ViewMode::Processes,
                    ViewMode::Services => ViewMode::Instances,
                    ViewMode::OS => ViewMode::Services,
                    ViewMode::Settings => ViewMode::OS,
                    ViewMode::Certificates => ViewMode::Settings,
                    ViewMode::LogInspect => ViewMode::LogInspect
                };
                let _ = self.fetch_state_snapshot();
            }
            KeyCode::PageUp => {
                if( self.view_mode == ViewMode::Instances )
                {
                    self.selected_instance_index = self.selected_instance_index.saturating_sub( 10 );
                }
                else if( self.view_mode == ViewMode::Services )
                {
                    self.selected_service_index = self.selected_service_index.saturating_sub( 10 );
                }
                else
                {
                    self.selected_index = self.selected_index.saturating_sub( 10 );
                }
            }
            KeyCode::PageDown => {
                if( self.view_mode == ViewMode::Instances )
                {
                    self.selected_instance_index = ( self.selected_instance_index + 10 ).min( self.instances.len().saturating_sub( 1 ));
                }
                else if( self.view_mode == ViewMode::Services )
                {
                    self.selected_service_index = ( self.selected_service_index + 10 ).min( self.filtered_services.len().saturating_sub( 1 ));
                }
                else
                {
                    self.selected_index = ( self.selected_index + 10 ).min( self.filtered_processes.len().saturating_sub( 1 ));
                }
            }
            KeyCode::Char( '/' ) => {
                if( self.view_mode == ViewMode::Processes )
                {
                    self.is_filter_mode = true;
                    self.filter_query.clear();
                }
            }
            KeyCode::Char( 's' ) => {
                if( self.view_mode == ViewMode::Processes )
                {
                    self.sort_desc = !self.sort_desc;
                    self.sort_processes();
                    self.update_filtered_list();
                }
                else if( self.view_mode == ViewMode::Instances )
                {
                    if let Some( instance ) = self.instances.get( self.selected_instance_index )
                    {
                        let name = instance.id.clone();
                        let status = instance.status.clone();

                        if( status == "RUNNING" )
                        {
                            self.confirm_instance_action = Some( InstanceAction::Stop );
                            self.confirm_instance_yes = false;
                        }
                        else
                        {
                            self.execute_start_instance(&name);
                        }
                    }
                }
            }
            KeyCode::Char( 't' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    if let Some( instance ) = self.instances.get( self.selected_instance_index )
                    {
                        if( instance.status == "RUNNING" )
                        {
                            self.confirm_instance_action = Some( InstanceAction::Stop );
                            self.confirm_instance_yes = false;
                        }
                    }
                }
                else if( self.view_mode == ViewMode::Services )
                {
                    self.service_sort = ServiceSort::Uptime;
                    self.service_sort_desc = !self.service_sort_desc;
                    self.update_filtered_services();
                }
            }
            KeyCode::Char( 'r' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    if let Some( instance ) = self.instances.get( self.selected_instance_index )
                    {
                        if( instance.status == "RUNNING" )
                        {
                            self.confirm_instance_action = Some( InstanceAction::Restart );
                            self.confirm_instance_yes = false;
                        }
                    }
                }
            }
            KeyCode::Char( 'x' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    if let Some( instance ) = self.instances.get( self.selected_instance_index )
                    {
                        self.confirm_remove_instance = Some( instance.id.clone() );
                        self.confirm_remove_instance_yes = false;
                    }
                }
                else if( self.view_mode == ViewMode::Certificates )
                {
                    if let Some( cert ) = self.certificates.get( self.selected_certificate_index )
                    {
                        self.confirm_clear_certificate = Some( cert.name.clone() );
                        self.confirm_clear_certificate_yes = false;
                    }
                }
            }
            KeyCode::Char( 'E' ) => {
                if( self.view_mode == ViewMode::Settings )
                {
                    self.show_status( "Fetching daemon configuration...", 3000 );
                    self.render();
                    match self.client.fetch_daemon_config_raw()
                    {
                        Ok( content ) => {
                            let editor = crate::editor::TextEditor::new(
                                "aether.yml".to_string(),
                                content,
                                "yaml".to_string(),
                                false,
                                None
                            );
                            self.editor_state = Some( editor );
                        }
                        Err( err ) => {
                            self.show_status( &format!( "Error: {}", err ), 4000 );
                        }
                    }
                }
            }

            KeyCode::Char( '1' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    self.selected_instance_tab = InstanceTab::Details;
                    let _ = self.fetch_state_snapshot();
                }
            }
            KeyCode::Char( '2' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    self.selected_instance_tab = InstanceTab::Networking;
                    let _ = self.fetch_state_snapshot();
                }
            }
            KeyCode::Char( '3' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    self.selected_instance_tab = InstanceTab::InstanceLog;
                    let _ = self.fetch_state_snapshot();
                }
            }
            KeyCode::Char( 'p' ) => {
                if( self.view_mode == ViewMode::Processes )
                {
                    self.set_sort_column( SortBy::Pid );
                }
            }
            KeyCode::Char( 'c' ) => {
                if( self.view_mode == ViewMode::Processes )
                {
                    self.set_sort_column( SortBy::Cpu );
                }
                else if( self.view_mode == ViewMode::Instances )
                {
                    self.active_form = Some( ActiveForm::CreateInstance( CreateInstanceForm {
                        package: InputField::new( String::new() ),
                        version: SelectField::new( vec![ "(no versions fetched)".to_string() ], String::new() ),
                        instance_name: InputField::new( String::new() ),
                        active_field: CreateInstanceFormField::Package,
                        last_fetched_package: None,
                    }));
                }
            }
            KeyCode::Char( 'C' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    let instance_name = self.instances.get( self.selected_instance_index ).map( |p| p.id.clone() );
                    if let Some( name ) = instance_name
                    {
                        self.show_status( "Fetching capabilities...", 3000 );
                        self.render();
                        match self.client.fetch_instance_config_raw( &name )
                        {
                            Ok( content ) => {
                                let cap_editor = crate::capabilities::CapabilitiesEditor::new(
                                    name.clone(),
                                    name,
                                    content
                                );
                                self.capabilities_state = Some( cap_editor );
                            }
                            Err( err ) => {
                                self.show_status( &format!( "Error: {}", err ), 4000 );
                            }
                        }
                    }
                }
            }
            KeyCode::Char( 'm' ) => {
                if( self.view_mode == ViewMode::Processes )
                {
                    self.set_sort_column( SortBy::Mem );
                }
            }
            KeyCode::Char( 'n' ) => {
                if( self.view_mode == ViewMode::Processes )
                {
                    self.set_sort_column( SortBy::Command );
                }
                else if( self.view_mode == ViewMode::Services )
                {
                    self.service_sort = ServiceSort::Name;
                    self.service_sort_desc = !self.service_sort_desc;
                    self.update_filtered_services();
                }
            }
            KeyCode::Char( 'u' ) => {
                if( self.view_mode == ViewMode::OS && self.is_linux_host() )
                {
                    self.confirm_system_action = Some(( false, "apt-get update && apt-get upgrade -y".to_string() ));
                    self.confirm_system_yes = false;
                }
                else if( self.view_mode == ViewMode::Instances )
                {
                    if let Some(instance) = self.instances.get(self.selected_instance_index) {
                        let package_name = instance.package.clone().unwrap_or_else(|| instance.id.clone());
                        self.active_form = Some( ActiveForm::UpdateInstance( UpdateInstanceForm {
                            version: SelectField::new( vec![ "(fetching versions...)".to_string() ], String::new() ),
                            active_field: UpdateInstanceFormField::Version,
                        }));
                        self.fetch_package_versions_for_update(&package_name);
                    }
                }
            }
            KeyCode::Char( 'g' ) => {
                if( self.view_mode == ViewMode::OS && self.is_linux_host() )
                {
                    self.confirm_system_action = Some(( true, "do-release-upgrade".to_string() ));
                    self.confirm_system_yes = false;
                }
            }
            KeyCode::Char( 'b' ) | KeyCode::Char( 'B' ) => {
                if self.view_mode == ViewMode::Instances {
                    if let Some(instance) = self.instances.get(self.selected_instance_index) {
                        let instance_id = instance.id.clone();
                        self.execute_backup_instance(&instance_id);
                    }
                }
            }
            KeyCode::Char( 'i' ) | KeyCode::Char( 'l' ) | KeyCode::Char( 'L' ) => {
                let show_podman_warning = self.configured_runtime == "podman" && !self.has_podman && self.is_linux_host();
                if key.code == KeyCode::Char('i') && (self.view_mode == ViewMode::OS || self.view_mode == ViewMode::Instances) && show_podman_warning {
                    self.confirm_install_tool = Some( true );
                    self.confirm_install_yes = false;
                } else if self.view_mode == ViewMode::Instances {
                    let instance_name = self.instances.get( self.selected_instance_index ).map( |p| p.id.clone() );
                    if let Some( name ) = instance_name
                    {
                        self.show_status( "Loading instance logs...", 3000 );
                        self.render();
                        match self.client.fetch_instance_logs( &name, 20000, None )
                        {
                            Ok( lines ) => {
                                let _ = execute!( stdout(), DisableMouseCapture );
                                self.inspect_log_lines = lines;
                                self.inspect_scroll_offset = 0;
                                self.inspect_search_query.clear();
                                self.inspect_search_results.clear();
                                self.inspect_search_index = 0;
                                self.view_mode = ViewMode::LogInspect;
                            }
                            Err( err ) => {
                                self.show_status( &format!( "Error: {}", err ), 4000 );
                            }
                        }
                    }
                }
            }
            KeyCode::Char( 'd' ) => {
                if( (self.view_mode == ViewMode::OS || self.view_mode == ViewMode::Instances) && self.is_linux_host() )
                {
                    let warning = self.configured_runtime == "podman" && !self.has_podman;
                    if( warning && self.has_docker )
                    {
                        self.confirm_use_docker = Some( true );
                        self.confirm_use_docker_yes = false;
                    }
                }
                else if( self.view_mode == ViewMode::Settings )
                {
                    if( self.settings_focus == SettingsFocus::RegistriesList )
                    {
                        let mut reg_list: Vec<String> = self.npm_registries.keys().cloned().collect();
                        reg_list.sort();
                        if let Some( name ) = reg_list.get( self.selected_registry_index )
                        {
                            self.confirm_delete_registry = Some( name.clone() );
                            self.confirm_delete_registry_yes = false;
                        }
                    }
                    else if( self.settings_focus == SettingsFocus::OrganizationsList )
                    {
                        let mut org_list: Vec<String> = self.npm_organizations.keys().cloned().collect();
                        org_list.sort();
                        if let Some( scope ) = org_list.get( self.selected_org_index )
                        {
                            self.confirm_delete_org = Some( scope.clone() );
                            self.confirm_delete_org_yes = false;
                        }
                    }
                }
            }
            KeyCode::Char( 'v' ) | KeyCode::Char( 'V' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    let instance_name = self.instances.get( self.selected_instance_index ).map( |p| p.id.clone() );
                    if let Some( name ) = instance_name
                    {
                        self.show_status( "Fetching pod .env configuration...", 3000 );
                        self.render();
                        match self.client.fetch_instance_env_raw( &name )
                        {
                            Ok( content ) => {
                                let editor = crate::editor::TextEditor::new(
                                    format!( "instances/{}/.env", name ),
                                    content,
                                    "env".to_string(),
                                    false,
                                    Some( name )
                                );
                                self.editor_state = Some( editor );
                            }
                            Err( err ) => {
                                self.show_status( &format!( "Error: {}", err ), 4000 );
                            }
                        }
                    }
                }
            }
            KeyCode::Char( 'e' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    let instance_name = self.instances.get( self.selected_instance_index ).map( |p| p.id.clone() );
                    if let Some( name ) = instance_name
                    {
                        self.show_status( "Fetching pod configuration...", 3000 );
                        self.render();
                        match self.client.fetch_instance_config_raw( &name )
                        {
                            Ok( content ) => {
                                let editor = crate::editor::TextEditor::new(
                                    format!( "instances/{}/config.json", name ),
                                    content,
                                    "json".to_string(),
                                    true,
                                    Some( name )
                                );
                                self.editor_state = Some( editor );
                            }
                            Err( err ) => {
                                self.show_status( &format!( "Error: {}", err ), 4000 );
                            }
                        }
                    }
                }
                else if( self.view_mode == ViewMode::Settings && self.active_form.is_none() )
                {
                    self.active_form = Some( ActiveForm::Settings( SettingsForm {
                        runtime: SelectField::new( vec![ "podman".to_string(), "docker".to_string() ], self.configured_runtime.clone() ),
                        api_bind: InputField::new( self.api_bind.clone() ),
                        instances_path: InputField::new( self.instances_path.clone() ),
                        cpu_limit: InputField::new( self.cpu_limit.map( |v| v.to_string() ).unwrap_or_default() ),
                        memory_limit: InputField::new( self.memory_limit.clone().unwrap_or_default() ),
                        active_field: SettingsFormField::Runtime,
                    }));
                }
            }
            KeyCode::Char( 'a' ) => {
                if( self.view_mode == ViewMode::Instances )
                {
                    self.selected_instance_tab = InstanceTab::AetherLog;
                }
                else if( self.view_mode == ViewMode::Settings && self.active_form.is_none() )
                {
                    if( self.settings_focus == SettingsFocus::RegistriesAdd || self.settings_focus == SettingsFocus::RegistriesList )
                    {
                        self.active_form = Some( ActiveForm::Registry( RegistryForm {
                            name: InputField::new( String::new() ),
                            url: InputField::new( "https://".to_string() ),
                            token: InputField::new( String::new() ),
                            active_field: RegistryFormField::Name,
                        }));
                    }
                    else if( self.settings_focus == SettingsFocus::OrganizationsAdd || self.settings_focus == SettingsFocus::OrganizationsList )
                    {
                        let mut reg_list: Vec<String> = self.npm_registries.keys().cloned().collect();
                        reg_list.sort();
                        self.active_form = Some( ActiveForm::Org( OrganizationForm {
                            scope: InputField::new( String::new() ),
                            registry_name: SelectField::new( reg_list, String::new() ),
                            active_field: OrganizationFormField::Scope,
                        }));
                    }
                }
            }
            KeyCode::Char( 'f' ) => {
                if( self.view_mode == ViewMode::Services )
                {
                    self.service_filter = match( self.service_filter )
                    {
                        ServiceFilter::All => ServiceFilter::Active,
                        ServiceFilter::Active => ServiceFilter::Inactive,
                        ServiceFilter::Inactive => ServiceFilter::All
                    };
                    self.update_filtered_services();
                }
            }
            KeyCode::Esc => {
                if( !self.filter_query.is_empty() )
                {
                    self.filter_query.clear();
                    self.selected_index = 0;
                    self.scroll_offset = 0;
                    self.update_filtered_list();
                }
            }
            KeyCode::Char( 'q' ) => {
                return true;
            }
            KeyCode::Enter => {
                if( self.view_mode == ViewMode::Settings && self.active_form.is_none() )
                {
                    match self.settings_focus {
                        SettingsFocus::RegistriesList => {
                            let mut list: Vec<(&String, &types::NpmRegistryConfig)> = self.npm_registries.iter().collect();
                            list.sort_by_key( |(k, _)| *k );
                            if( self.selected_registry_index < list.len() )
                            {
                                let (name, cfg) = list[self.selected_registry_index];
                                self.active_form = Some( ActiveForm::Registry( RegistryForm {
                                    name: InputField::new( name.to_string() ),
                                    url: InputField::new( cfg.url.to_string() ),
                                    token: InputField::new( cfg.token.clone().unwrap_or_default() ),
                                    active_field: RegistryFormField::Name,
                                }));
                            }
                        }
                        SettingsFocus::RegistriesAdd => {
                            self.active_form = Some( ActiveForm::Registry( RegistryForm {
                                name: InputField::new( String::new() ),
                                url: InputField::new( "https://".to_string() ),
                                token: InputField::new( String::new() ),
                                active_field: RegistryFormField::Name,
                            }));
                        }
                        SettingsFocus::OrganizationsList => {
                            let mut list: Vec<(&String, &String)> = self.npm_organizations.iter().collect();
                            list.sort_by_key( |(k, _)| *k );
                            if( self.selected_org_index < list.len() )
                            {
                                let (scope, reg_name) = list[self.selected_org_index];
                                let mut registries_list: Vec<String> = self.npm_registries.keys().cloned().collect();
                                registries_list.sort();
                                self.active_form = Some( ActiveForm::Org( OrganizationForm {
                                    scope: InputField::new( scope.to_string() ),
                                    registry_name: SelectField::new( registries_list, reg_name.to_string() ),
                                    active_field: OrganizationFormField::Scope,
                                }));
                            }
                        }
                        SettingsFocus::OrganizationsAdd => {
                            let mut registries_list: Vec<String> = self.npm_registries.keys().cloned().collect();
                            registries_list.sort();
                            self.active_form = Some( ActiveForm::Org( OrganizationForm {
                                scope: InputField::new( String::new() ),
                                registry_name: SelectField::new( registries_list, String::new() ),
                                active_field: OrganizationFormField::Scope,
                            }));
                        }
                    }
                }
            }
            KeyCode::Backspace | KeyCode::Delete => {
                if( self.view_mode == ViewMode::Settings && self.active_form.is_none() )
                {
                    match self.settings_focus {
                        SettingsFocus::RegistriesList => {
                            let mut list: Vec<(&String, &types::NpmRegistryConfig)> = self.npm_registries.iter().collect();
                            list.sort_by_key( |(k, _)| *k );
                            if( self.selected_registry_index < list.len() )
                            {
                                let (name, _) = list[self.selected_registry_index];
                                self.confirm_delete_registry = Some( name.to_string() );
                                self.confirm_delete_registry_yes = false;
                            }
                        }
                        SettingsFocus::OrganizationsList => {
                            let mut list: Vec<(&String, &String)> = self.npm_organizations.iter().collect();
                            list.sort_by_key( |(k, _)| *k );
                            if( self.selected_org_index < list.len() )
                            {
                                let (scope, _) = list[self.selected_org_index];
                                self.confirm_delete_org = Some( scope.to_string() );
                                self.confirm_delete_org_yes = false;
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }

        false
    }

    pub fn handle_key( &mut self, key: KeyEvent ) -> bool
    {
        self.handle_key_new( key )
    }

    fn execute_confirm_instance_action( &mut self, action: InstanceAction )
    {
        if let Some( instance ) = self.instances.get( self.selected_instance_index )
        {
            let name = instance.id.clone();
            let pid = instance.pid;
            
            match( action )
            {
                InstanceAction::Stop => {
                    let status = instance.status.clone();
                    if status == "STOPPED"
                    {
                        self.show_status( &format!( "Instance \"{}\" is already stopped.", name ), 2000 );
                    }
                    else
                    {
                        self.execute_stop_instance(&name, pid);
                    }
                }
                InstanceAction::Restart => {
                    self.execute_restart_instance(&name, pid);
                }
            }
        }
    }

    fn execute_kill_process( &mut self )
    {
        if let Some( target ) = self.filtered_processes.get( self.selected_index )
        {
            let pid = target.pid;

            if( self.send_daemon_command( "/api/kill", json!({ "pid": pid }) ))
            {
                self.show_status( &format!( "Successfully sent SIGKILL to PID {}", pid ), 2500 );
            }
            else
            {
                self.show_status( &format!( "Failed to terminate PID {}", pid ), 3000 );
            }
        }
        let _ = self.update_data();
    }

    fn set_sort_column( &mut self, col: SortBy )
    {
        if( self.sort_by == col )
        {
            self.sort_desc = !self.sort_desc;
        }
        else
        {
            self.sort_by = col;
            self.sort_desc = true;
        }

        self.sort_processes();
        self.update_filtered_list();
    }

    fn run_inspect_search(&mut self) {
        self.inspect_search_results.clear();
        self.inspect_search_index = 0;
        if self.inspect_search_query.is_empty() {
            return;
        }

        let query = self.inspect_search_query.to_lowercase();
        for (idx, line) in self.inspect_log_lines.iter().enumerate() {
            let stripped = crate::terminal::utils::strip_ansi(line).to_lowercase();
            if stripped.contains(&query) {
                self.inspect_search_results.push(idx);
            }
        }

        if !self.inspect_search_results.is_empty() {
            self.scroll_to_inspect_line(self.inspect_search_results[0]);
        }
    }

    fn scroll_to_inspect_line(&mut self, line_idx: usize) {
        let view_height = self.terminal_height.saturating_sub(2) as usize;
        let log_len = self.inspect_log_lines.len();
        if log_len <= view_height {
            self.inspect_scroll_offset = 0;
            return;
        }

        let target_offset = log_len.saturating_sub(line_idx).saturating_sub(view_height / 2);
        let max_scroll = log_len.saturating_sub(view_height);
        self.inspect_scroll_offset = target_offset.min(max_scroll);
    }

    fn open_inspect_date_dialog(&mut self) {
        let log_len = self.inspect_log_lines.len();
        let scan_start = log_len.saturating_sub(100);
        
        let mut detected_format = "YYYY-MM-DD HH:MM:SS";
        let mut sample_value = webergency_stack_core::time::UtcDateTime::now().format("%Y-%m-%d %H:%M:%S");

        for idx in (scan_start..log_len).rev() {
            let line = crate::terminal::utils::strip_ansi(&self.inspect_log_lines[idx]);
            
            if let Some(pos) = crate::terminal::utils::find_timestamp_iso(&line) {
                detected_format = "YYYY-MM-DD HH:MM:SS";
                sample_value = line[pos..pos+19].to_string();
                break;
            }
            
            if let Some(pos) = crate::terminal::utils::find_timestamp_clf(&line) {
                detected_format = "DD/MMM/YYYY:HH:MM:SS";
                sample_value = line[pos..pos+20].to_string();
                break;
            }

            if let Some(pos) = crate::terminal::utils::find_timestamp_syslog(&line) {
                detected_format = "MMM DD HH:MM:SS";
                sample_value = line[pos..pos+15].to_string();
                break;
            }
        }

        self.inspect_date_template = detected_format.to_string();
        self.inspect_date_dialog = Some(sample_value);
        self.inspect_date_format_msg = "Press Enter to Go".to_string();
    }

    fn navigate_to_inspect_date(&mut self, target_str: &str) -> bool {
        if target_str.is_empty() {
            return false;
        }

        let target_lower = target_str.trim().to_lowercase();
        let mut best_match_idx = None;
        for (idx, line) in self.inspect_log_lines.iter().enumerate() {
            let cleaned = crate::terminal::utils::strip_ansi(line);
            let cleaned_lower = cleaned.to_lowercase();
            if let Some(pos) = cleaned_lower.find(&target_lower) {
                if crate::terminal::utils::is_valid_timestamp_position(&cleaned, pos, target_lower.len()) {
                    best_match_idx = Some(idx);
                    break;
                }
            }
        }

        if let Some(idx) = best_match_idx {
            self.scroll_to_inspect_line(idx);
            return true;
        }

        let parsed_target = crate::terminal::utils::parse_any_date(target_str);
        if let Some(t_date) = parsed_target {
            let mut closest_idx = None;
            for (idx, line) in self.inspect_log_lines.iter().enumerate() {
                let cleaned = crate::terminal::utils::strip_ansi(line);
                if let Some(l_date) = crate::terminal::utils::extract_and_parse_date(&cleaned) {
                    if l_date >= t_date {
                        closest_idx = Some(idx);
                        break;
                    }
                }
            }
            if let Some(idx) = closest_idx {
                self.scroll_to_inspect_line(idx);
                return true;
            }
        }

        false
    }
}
