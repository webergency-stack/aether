use std::io::{stdout, Write};
use crossterm::{
    cursor, execute,
    event::{EnableMouseCapture, DisableMouseCapture},
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen}
};
use webergency_stack_core::config::ConfigValue;
use webergency_stack_core::config::json as json_engine;
use webergency_stack_core::json;
use crate::terminal::forms::{RegistryForm, CreateInstanceForm, OrganizationForm, SettingsForm, PortVariablesForm, PortVariableField, ActiveForm};
use crate::terminal::fields::{SelectField, InputField};
use crate::terminal::{TerminalManager, Activity, ActivityStep};
impl TerminalManager {
    pub(crate) fn install_container_tool( &mut self )
    {
        self.show_status( "INSTALLING CONTAINER DEPENDENCIES ON HOST...", 15000 );
        
        let success = self.send_daemon_command( "/api/install-container-tool", json!({}) );
        
        if( success )
        {
            self.show_status( "CONTAINER DEPENDENCIES INSTALLED SUCCESSFULLY!", 3000 );
        }
        else
        {
            self.show_status( "FAILED TO INSTALL CONTAINER DEPENDENCIES ON HOST.", 4000 );
        }
        
        let _ = self.update_data();
    }

    pub(crate) fn select_use_docker( &mut self )
    {
        self.show_status( "CONFIGURING HOST DAEMON TO USE DOCKER...", 10000 );
        
        let success = self.send_daemon_command( "/api/configure-runtime", json!({ "runtime": "docker" }) );
        
        if( success )
        {
            self.show_status( "DAEMON CONFIGURED TO USE DOCKER SUCCESSFULLY!", 3000 );
        }
        else
        {
            self.show_status( "FAILED TO CONFIGURE DAEMON TO USE DOCKER.", 4000 );
        }
        
        let _ = self.update_data();
    }

    pub(crate) fn execute_save_registry( &mut self, form: &RegistryForm )
    {
        if( form.name.value.is_empty() || form.url.value.is_empty() )
        {
            self.show_status( "FAILED: NAME AND URL ARE REQUIRED.", 3000 );
            return;
        }
        self.show_status( "SAVING NPM REGISTRY TO DAEMON...", 5000 );
        
        let token_opt = if form.token.value.trim().is_empty() { None } else { Some( form.token.value.trim() ) };
        let success = self.send_daemon_command(
            "/api/npm/registry",
            json!({ "name": form.name.value.trim(), "url": form.url.value.trim(), "token": token_opt })
        );
        
        if( success )
        {
            self.show_status( "NPM REGISTRY SAVED SUCCESSFULLY!", 3000 );
        }
        else
        {
            self.show_status( "FAILED TO SAVE NPM REGISTRY TO DAEMON.", 4000 );
        }
        
        let _ = self.update_data();
    }

    pub(crate) fn execute_delete_registry( &mut self, name: &str )
    {
        self.show_status( "DELETING NPM REGISTRY FROM DAEMON...", 5000 );
        
        let success = self.send_daemon_command( "/api/npm/registry/delete", json!({ "name": name }) );
        
        if( success )
        {
            self.show_status( "NPM REGISTRY DELETED SUCCESSFULLY!", 3000 );
            self.selected_registry_index = 0;
            self.scroll_registry_offset = 0;
        }
        else
        {
            self.show_status( "FAILED TO DELETE NPM REGISTRY FROM DAEMON.", 4000 );
        }
        
        let _ = self.update_data();
    }

    pub(crate) fn execute_create_instance( &mut self, form: &CreateInstanceForm )
    {
        let package_val = form.package.value.trim();
        let instance_val = form.instance_name.value.trim();
        if package_val.is_empty() || instance_val.is_empty() {
            self.show_status( "FAILED: PACKAGE NAME AND INSTANCE NAME ARE REQUIRED.", 3000 );
            return;
        }

        let package = package_val.to_string();
        let instance_name = instance_val.to_string();
        let version_val = form.version.value();
        let version = if version_val.trim().is_empty() || version_val == "latest" || version_val == "(no versions fetched)" || version_val == "(failed to fetch)" {
            None
        } else {
            Some( version_val.trim().to_string() )
        };

        let act_id = format!("create-{}", instance_name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(act_id.clone(), "Creating instance", format!("{} [{}]", package, instance_name));
        activity.push_step(ActivityStep::Spinner { status: "Preparing container sandbox...".to_string() });
        self.activities.push(activity);

        self.show_status( "CREATING NEW INSTANCE IN BACKGROUND...", 3000 );

        // Spawn background thread
        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let package_clone = package.clone();
        let instance_clone = instance_name.clone();
        let version_clone = version.clone();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || {
            match client.create_instance( &package_clone, &instance_clone, version_clone.as_deref(), false ) {
                Ok(instance_id) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                        id: act_id_clone,
                        message: format!("Created successfully"),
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

    pub(crate) fn execute_update_instance( &mut self, name: &str, version: &str )
    {
        if name.is_empty() || version.is_empty() || version == "(failed to fetch)" {
            self.show_status( "FAILED: INVALID INSTANCE OR VERSION.", 3000 );
            return;
        }

        let act_id = format!("update-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(act_id.clone(), "Blue-Green Rolling Update", self.format_instance_display_name(name));
        activity.push_step(ActivityStep::Spinner { status: format!("Rolling update to version {} (zero downtime)...", version) });
        self.activities.push(activity);

        if let Some(instance) = self.instances.iter_mut().find(|p| p.id == name) {
            instance.status = "UPDATING".to_string();
        }

        self.show_status( "ROLLING UPDATE IN PROGRESS (ZERO DOWNTIME)...", 3000 );

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name.to_string();
        let version_clone = version.to_string();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || {
            match client.update_instance( &name_clone, &version_clone ) {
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

    pub(crate) fn execute_remove_instance( &mut self, name: &str )
    {
        if name.is_empty() {
            return;
        }

        let act_id = format!("remove-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(act_id.clone(), "Removing instance", self.format_instance_display_name(name));
        activity.push_step(ActivityStep::Spinner { status: "Stopping and removing container...".to_string() });
        self.activities.push(activity);

        self.show_status( "REMOVING INSTANCE IN BACKGROUND...", 3000 );

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name.to_string();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || {
            match client.remove_instance( &name_clone ) {
                Ok(_) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                        id: act_id_clone,
                        message: format!("Removed successfully"),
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

    pub(crate) fn execute_clear_certificate( &mut self, name: &str )
    {
        if name.is_empty() {
            return;
        }

        let act_id = format!("clear-cert-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(act_id.clone(), "Clearing certificate", name.to_string());
        activity.push_step(ActivityStep::Spinner { status: "Deleting certificate...".to_string() });
        self.activities.push(activity);

        self.show_status( "CLEARING CERTIFICATE IN BACKGROUND...", 3000 );

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name.to_string();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || {
            match client.clear_certificate( &name_clone ) {
                Ok(_) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                        id: act_id_clone,
                        message: format!("Certificate cleared successfully"),
                        result_id: None,
                    });
                }
                Err(err) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                        id: act_id_clone,
                        message: err,
                    });
                }
            }
        });
    }


    pub(crate) fn fetch_package_versions_for_form( &mut self )
    {
        let package = if let Some( ActiveForm::CreateInstance(ref form) ) = self.active_form {
            form.package.value.trim().to_string()
        } else {
            return;
        };

        if package.is_empty() {
            return;
        }

        self.show_status( "FETCHING PACKAGE VERSIONS FROM REGISTRY...", 10000 );
        self.render();

        match self.client.npm_view( &package )
        {
            Ok( data ) => {
                let mut versions: Vec<String> = Vec::new();
                if let Some( versions_obj ) = data.get( "versions" ).and_then( |v| v.as_object() )
                {
                    for ver in versions_obj.keys()
                    {
                        versions.push( ver.clone() );
                    }
                }

                // Sort versions descending (newest semver version first)
                versions.sort_by( |a, b| {
                    let a_parts: Vec<&str> = a.split('-').next().unwrap_or(a).split('.').collect();
                    let b_parts: Vec<&str> = b.split('-').next().unwrap_or(b).split('.').collect();
                    for (p_a, p_b) in a_parts.iter().zip(b_parts.iter()) {
                        let n_a = p_a.parse::<u32>();
                        let n_b = p_b.parse::<u32>();
                        match (n_a, n_b) {
                            (Ok(num_a), Ok(num_b)) if num_a != num_b => return num_b.cmp(&num_a),
                            _ => {
                                if p_a != p_b {
                                    return p_b.cmp(p_a);
                                }
                            }
                        }
                    }
                    b.cmp(a)
                });

                let latest_version = data.get( "dist-tags" )
                    .and_then( |d| d.get( "latest" ) )
                    .and_then( |l| l.as_str() )
                    .map( |s| s.to_string() );

                if versions.is_empty()
                {
                    versions.push( "latest".to_string() );
                }

                if let Some( ActiveForm::CreateInstance(ref mut form) ) = self.active_form
                {
                    let initial = latest_version.clone().unwrap_or_else( || versions.first().cloned().unwrap_or_default() );
                    form.version = SelectField::new( versions, initial );
                    form.last_fetched_package = Some( package );
                    form.version.active_idx = form.version.selected_idx;
                }
                self.show_status( "PACKAGE VERSIONS RETRIEVED SUCCESSFULLY!", 2000 );
            }
            Err( e ) => {
                self.show_status( &format!( "FAILED TO FETCH VERSIONS: {}", e ).to_uppercase(), 5000 );
                if let Some( ActiveForm::CreateInstance(ref mut form) ) = self.active_form
                {
                    form.version = SelectField::new( vec![ "latest".to_string(), "(failed to fetch)".to_string() ], "latest".to_string() );
                    form.last_fetched_package = Some( package );
                }
            }
        }
    }

    pub(crate) fn fetch_package_versions_for_update( &mut self, package: &str )
    {
        if package.is_empty() {
            return;
        }

        self.show_status( "FETCHING PACKAGE VERSIONS FOR UPDATE...", 10000 );
        self.render();

        match self.client.npm_view( package )
        {
            Ok( data ) => {
                let mut versions: Vec<String> = Vec::new();
                if let Some( versions_obj ) = data.get( "versions" ).and_then( |v| v.as_object() )
                {
                    for ver in versions_obj.keys()
                    {
                        versions.push( ver.clone() );
                    }
                }

                // Sort versions descending (newest semver version first)
                versions.sort_by( |a, b| {
                    let a_parts: Vec<&str> = a.split('-').next().unwrap_or(a).split('.').collect();
                    let b_parts: Vec<&str> = b.split('-').next().unwrap_or(b).split('.').collect();
                    for (p_a, p_b) in a_parts.iter().zip(b_parts.iter()) {
                        let n_a = p_a.parse::<u32>();
                        let n_b = p_b.parse::<u32>();
                        match (n_a, n_b) {
                            (Ok(num_a), Ok(num_b)) if num_a != num_b => return num_b.cmp(&num_a),
                            _ => {
                                if p_a != p_b {
                                    return p_b.cmp(p_a);
                                }
                            }
                        }
                    }
                    b.cmp(a)
                });

                let latest_version = data.get( "dist-tags" )
                    .and_then( |d| d.get( "latest" ) )
                    .and_then( |l| l.as_str() )
                    .map( |s| s.to_string() );

                if versions.is_empty()
                {
                    versions.push( "latest".to_string() );
                }

                if let Some( ActiveForm::UpdateInstance(ref mut form) ) = self.active_form
                {
                    let initial = latest_version.clone().unwrap_or_else( || versions.first().cloned().unwrap_or_default() );
                    form.version = SelectField::new( versions, initial );
                    form.version.active_idx = form.version.selected_idx;
                }
                self.show_status( "PACKAGE VERSIONS RETRIEVED SUCCESSFULLY!", 2000 );
            }
            Err( e ) => {
                self.show_status( &format!( "FAILED TO FETCH VERSIONS: {}", e ).to_uppercase(), 5000 );
                if let Some( ActiveForm::UpdateInstance(ref mut form) ) = self.active_form
                {
                    form.version = SelectField::new( vec![ "latest".to_string(), "(failed to fetch)".to_string() ], "latest".to_string() );
                }
            }
        }
    }


    pub(crate) fn execute_save_organization( &mut self, form: &OrganizationForm )
    {
        let registry_val = form.registry_name.value();
        let scope_clean = form.scope.value.trim().strip_prefix('@').unwrap_or( form.scope.value.trim() ).trim();
        if( scope_clean.is_empty() || registry_val.is_empty() )
        {
            self.show_status( "FAILED: SCOPE NAME AND TARGET REGISTRY ARE REQUIRED.", 3000 );
            return;
        }
        self.show_status( "SAVING ORGANIZATION SCOPE TO DAEMON...", 5000 );
        
        let success = self.send_daemon_command(
            "/api/npm/organization",
            json!({ "scope": scope_clean.to_string(), "registry": registry_val.trim() })
        );
        
        if( success )
        {
            self.show_status( "ORGANIZATION SCOPE SAVED SUCCESSFULLY!", 3000 );
        }
        else
        {
            self.show_status( "FAILED TO SAVE ORGANIZATION SCOPE TO DAEMON.", 4000 );
        }
        
        let _ = self.update_data();
    }

    pub(crate) fn execute_delete_organization( &mut self, scope: &str )
    {
        self.show_status( "DELETING ORGANIZATION SCOPE FROM DAEMON...", 5000 );
        
        let success = self.send_daemon_command( "/api/npm/organization/delete", json!({ "scope": scope }) );
        
        if( success )
        {
            self.show_status( "ORGANIZATION SCOPE DELETED SUCCESSFULLY!", 3000 );
            self.selected_org_index = 0;
            self.scroll_org_offset = 0;
        }
        else
        {
            self.show_status( "FAILED TO DELETE ORGANIZATION SCOPE FROM DAEMON.", 4000 );
        }
        
        let _ = self.update_data();
    }

    pub(crate) fn execute_save_config( &mut self, form: &SettingsForm )
    {
        let runtime_val = form.runtime.value();
        if( runtime_val.is_empty() || form.api_bind.value.is_empty() || form.instances_path.value.is_empty() )
        {
            self.show_status( "FAILED: RUNTIME, API BIND, AND INSTANCES PATH ARE REQUIRED.", 3000 );
            return;
        }
        
        let cpu_limit: Option<f64> = if form.cpu_limit.value.trim().is_empty() || form.cpu_limit.value.to_lowercase() == "none" {
            None
        } else {
            match form.cpu_limit.value.trim().parse::<f64>() {
                Ok( val ) => Some( val ),
                Err(_) => {
                    self.show_status( "FAILED: INVALID CPU LIMIT (MUST BE A NUMBER OR EMPTY).", 3000 );
                    return;
                }
            }
        };

        let memory_limit: Option<String> = if form.memory_limit.value.trim().is_empty() || form.memory_limit.value.to_lowercase() == "none" {
            None
        } else {
            Some( form.memory_limit.value.trim().to_string() )
        };

        self.show_status( "SAVING DAEMON CONFIGURATION...", 5000 );
        
        let success = self.send_daemon_command(
            "/api/config",
            json!({
                "runtime": runtime_val.trim(),
                "api_bind": form.api_bind.value.trim(),
                "instances_path": form.instances_path.value.trim(),
                "cpu_limit": cpu_limit,
                "memory_limit": memory_limit
            })
        );
        
        if( success )
        {
            self.show_status( "DAEMON CONFIGURATION SAVED SUCCESSFULLY!", 3000 );
        }
        else
        {
            self.show_status( "FAILED TO SAVE CONFIGURATION TO DAEMON.", 4000 );
        }
        
        let _ = self.update_data();
    }

    pub(crate) fn execute_system_command( &mut self, cmd: String )
    {
        let _ = disable_raw_mode();
        let _ = execute!( stdout(), LeaveAlternateScreen, cursor::Show, DisableMouseCapture );

        println!( "\r\n\x1b[1;36m>>> Executing Host System Command: {}\x1b[0m\r\n", cmd );

        let status = std::process::Command::new( "sh" )
            .arg( "-c" )
            .arg( &cmd )
            .status();

        println!( "\r\n" );
        match( status )
        {
            Ok( s ) if s.success() => {
                println!( "\x1b[1;32m>>> Command completed successfully!\x1b[0m\r\n" );
            }
            Ok( s ) => {
                println!( "\x1b[1;31m>>> Command failed with exit status: {}\x1b[0m\r\n", s );
            }
            Err( err ) => {
                println!( "\x1b[1;31m>>> Failed to execute command: {}\x1b[0m\r\n", err );
            }
        }

        print!( "Press ENTER to return to Aether Monitor..." );
        let _ = stdout().flush();
        let mut input = String::new();
        let _ = std::io::stdin().read_line( &mut input );

        let _ = enable_raw_mode();
        let _ = execute!( stdout(), EnterAlternateScreen, cursor::Hide, EnableMouseCapture );
        self.force_full_redraw = true;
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

        let mut activity = Activity::new(act_id.clone(), "Starting instance", self.format_instance_display_name(&name_str));
        activity.push_step(ActivityStep::Spinner { status: "Starting container...".to_string() });
        self.activities.push(activity);

        if let Some(instance) = self.instances.iter_mut().find(|p| p.id == name_str) {
            instance.status = "STARTING".to_string();
        }

        self.show_status(&format!("STARTING INSTANCE \"{}\" IN BACKGROUND...", self.format_instance_display_name(name)), 3000);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name_str.clone();
        let act_id_clone = act_id.clone();
        let image_clone = image.to_string();
        let command_clone = command.to_vec();

        std::thread::spawn(move || {
            match client.start_instance(&name_clone, approvals) {
                Ok(response) => {
                    let success = response.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                    if success {
                        let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                            id: act_id_clone,
                            message: format!("Started successfully"),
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
                        let error = response.get("error").and_then(|v| v.as_str()).unwrap_or("Failed to start");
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
            }
        });
    }

    pub(crate) fn execute_stop_instance(&mut self, name: &str, pid: Option<u32>) {
        let name_str = name.to_string();
        let act_id = format!("stop-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(act_id.clone(), "Stopping instance", self.format_instance_display_name(&name_str));
        activity.push_step(ActivityStep::Spinner { status: "Stopping container...".to_string() });
        self.activities.push(activity);

        if let Some(instance) = self.instances.iter_mut().find(|p| p.id == name_str) {
            instance.status = "STOPPING".to_string();
        }

        self.show_status(&format!("STOPPING INSTANCE \"{}\" IN BACKGROUND...", self.format_instance_display_name(name)), 3000);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let act_id_clone = act_id.clone();
        let name_clone = name_str.clone();

        std::thread::spawn(move || {
            let pid_val = pid.unwrap_or(0);
            let success = client.send_command("/api/stop", json!({
                "pid": pid_val,
                "id": name_clone,
                "instanceId": name_clone,
                "instance_id": name_clone
            }));

            if success {
                let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                    id: act_id_clone,
                    message: format!("Stopped successfully"),
                    result_id: None,
                });
            } else {
                let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                    id: act_id_clone,
                    message: format!("Failed to stop"),
                });
            }
        });
    }

    pub(crate) fn execute_restart_instance(&mut self, name: &str, _pid: Option<u32>) {
        let name_str = name.to_string();
        let act_id = format!("restart-{}", name);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(act_id.clone(), "Restarting instance", self.format_instance_display_name(&name_str));
        activity.push_step(ActivityStep::Spinner { status: "Restarting container...".to_string() });
        self.activities.push(activity);

        if let Some(instance) = self.instances.iter_mut().find(|p| p.id == name_str) {
            instance.status = "RESTARTING".to_string();
        }

        self.show_status(&format!("RESTARTING INSTANCE \"{}\" IN BACKGROUND...", self.format_instance_display_name(name)), 3000);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let name_clone = name_str.clone();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || {
            match client.restart_instance(&name_clone, None) {
                Ok(()) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivitySuccess {
                        id: act_id_clone,
                        message: format!("Restarted successfully"),
                        result_id: None,
                    });
                }
                Err(e) => {
                    let _ = tx.send(crate::terminal::TaskResult::ActivityFailed {
                        id: act_id_clone,
                        message: format!("Failed to restart: {}", e),
                    });
                }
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
        if let Ok(raw_json) = self.client.fetch_instance_config_raw(instance_id) {
            if let Ok(json) = json_engine::from_str::<ConfigValue>(&raw_json) {
                let mut variables = Vec::new();
                if let Some(vars) = json.get("variables").and_then(|v| v.as_object()) {
                    for (k, v) in vars {
                        if let Some(val) = v.as_str() {
                            if val.is_empty() {
                                variables.push(PortVariableField {
                                    label: k.clone(),
                                    original_key: k.clone(),
                                    original_val: "".to_string(),
                                    field: InputField::new("".to_string()),
                                });
                            }
                        }
                    }
                }

                if !variables.is_empty() {
                    self.active_form = Some(ActiveForm::PortVariables(PortVariablesForm {
                        instance_id: instance_id.to_string(),
                        variables,
                        active_index: 0,
                        raw_config_json: raw_json,
                    }));
                    self.show_status("CONFIGURE INSTANCE VARIABLES", 5000);
                    return;
                }
            }
        }
        // If no empty variables or if fetch fails, we just do nothing (the flow ends).
    }

    pub(crate) fn continue_to_env_editor(&mut self, instance_id: &str) {
        if let Ok(example_content) = self.client.fetch_instance_env_example_raw(instance_id) {
            let editor = crate::editor::TextEditor::new(
                ".env".to_string(),
                example_content,
                "env".to_string(),
                true,
                Some(instance_id.to_string()),
            );
            self.editor_state = Some(editor);
        }
    }

    pub(crate) fn submit_port_variables(&mut self, form: PortVariablesForm) {
        let instance_id = form.instance_id.clone();
        if let Ok(mut json) = json_engine::from_str::<ConfigValue>(&form.raw_config_json) {
            if let Some(ConfigValue::Object(vars)) = json.get_mut("variables") {
                for var in &form.variables {
                    vars.insert(var.original_key.clone(), ConfigValue::String(var.field.value.trim().to_string()));
                }
            }
            let updated_text = json_engine::to_string_pretty(&json);
            match self.client.save_instance_config_raw(&form.instance_id, &updated_text) {
                Ok(success) => {
                    if success {
                        self.show_status("VARIABLES SAVED. GENERATING CERTIFICATES...", 5000);
                        
                        let act_id = format!("generate-certs-{}", instance_id);
                        self.activities.retain(|act| act.id != act_id);

                        let mut activity = Activity::new(act_id.clone(), "Generating SSL certs", self.format_instance_display_name(&instance_id));
                        activity.push_step(ActivityStep::Spinner { status: "Generating certificates...".to_string() });
                        self.activities.push(activity);

                        let client = self.client.clone();
                        let tx = self.task_tx.clone();
                        let instance_id_clone = instance_id.clone();
                        let act_id_clone = act_id.clone();

                        std::thread::spawn(move || {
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
                            });
                        } else {
                            self.show_status("ERROR: DAEMON REJECTED CONFIG UPDATE.", 3000);
                        }
                    }
                    Err(e) => {
                        self.show_status(&format!("ERROR SAVING CONFIG: {}", e), 3000);
                    }
                }
            }
        }

    pub(crate) fn execute_backup_instance( &mut self, instance_id: &str )
    {
        self.show_status("CREATING INSTANCE BACKUP...", 5000);
        let act_id = format!("backup-{}", instance_id);
        self.activities.retain(|act| act.id != act_id);

        let mut activity = Activity::new(act_id.clone(), "Creating Backup", self.format_instance_display_name(instance_id));
        activity.push_step(ActivityStep::Spinner { status: "Packaging configuration and volumes...".to_string() });
        self.activities.push(activity);

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        let inst_id = instance_id.to_string();
        let act_id_clone = act_id.clone();

        std::thread::spawn(move || {
            match client.create_backup(&inst_id, None) {
                Ok((path, secrets_omitted)) => {
                    let message = if secrets_omitted {
                        format!("Backup created: {} (secrets omitted; pass a passphrase to include them)", path)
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
            }
        });
    }

}
