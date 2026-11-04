use crate::terminal::{TerminalManager, TouchRegion, ClickAction, InstanceAction};
use crate::terminal::dialog::{DialogRow, Alignment, draw_dialog, draw_confirm_dialog, get_dialog_width};
use crate::terminal::forms::ActiveForm;

pub fn draw_dialog_content(
    mgr: &TerminalManager,
    start_x: usize,
    start_y: usize,
    dialog_width: usize,
    regions: &mut Vec<TouchRegion>,
) -> Option<(usize, usize, Vec<String>)> {
    // 0. Confirm Certbot SSL Certificate Generation Prompt
    if let Some(ref prompt_state) = mgr.certbot_prompt {
        let domain = &prompt_state.domains[prompt_state.current_domain_idx];
        let title = " GENERATE SSL CERTIFICATE ";
        let target_name = format!("Domain: {}", domain);
        let prompt = "Generate SSL certificate via certbot?";
        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, prompt,
            mgr.certbot_prompt_yes,
            ClickAction::ConfirmCertbotPrompt(true), ClickAction::ConfirmCertbotPrompt(false),
            regions
        );
        return Some((w, h, lines));
    }

    // 1. Confirm instance Stop/Restart Actions
    if let Some(action) = mgr.confirm_instance_action {
        if let Some(instance) = mgr.instances.get(mgr.selected_instance_index) {
            let title = match action {
                InstanceAction::Stop => " STOP INSTANCE ",
                InstanceAction::Restart => " RESTART INSTANCE ",
            };
            
            let prompt = format!(
                "Are you sure you want to {}?",
                match action { 
                    InstanceAction::Stop => "stop this instance", 
                    InstanceAction::Restart => "restart this instance",
                }
            );
            let target_name = format!("Instance: {}", mgr.format_instance_display_name(&instance.id));

            let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
            let (w, h, lines) = draw_confirm_dialog(
                start_x, start_y, dialog_width,
                &formatted_title, &target_name, &prompt,
                mgr.confirm_instance_yes,
                ClickAction::ConfirmInstance(true), ClickAction::ConfirmInstance(false),
                regions
            );
            return Some((w, h, lines));
        }
    }

    // 2. Confirm Remove Instance
    if let Some(ref name) = mgr.confirm_remove_instance {
        let title = " REMOVE INSTANCE ";
        let prompt = "Are you sure you want to remove this instance?";
        let target_name = format!("Instance: {}", mgr.format_instance_display_name(name));
        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, &prompt,
            mgr.confirm_remove_instance_yes,
            ClickAction::ConfirmRemoveInstance(true), ClickAction::ConfirmRemoveInstance(false),
            regions
        );
        return Some((w, h, lines));
    }

    // 3. Confirm Start New Instance (post-creation)
    if let Some(ref instance_id) = mgr.confirm_start_new_instance {
        let title = " START INSTANCE ";
        let prompt = "Instance created. Start it now?";
        let target_name = format!("Instance: {}", mgr.format_instance_display_name(instance_id));
        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, &prompt,
            mgr.confirm_start_new_instance_yes,
            ClickAction::ConfirmStartNewInstance(true), ClickAction::ConfirmStartNewInstance(false),
            regions
        );
        return Some((w, h, lines));
    }

    // 5. Form: CreateInstanceForm
    if let Some(ActiveForm::CreateInstance(ref form)) = mgr.active_form {
        let pkg_selected = form.active_field == crate::terminal::forms::CreateInstanceFormField::Package;
        let pkg_prompt = "  Package Name:    ";
        let pkg_input = form.package.render(39, pkg_selected);
        let pkg_line = format!("{}{}", pkg_prompt, pkg_input);

        let ver_selected = form.active_field == crate::terminal::forms::CreateInstanceFormField::Version;
        let ver_prompt = "  Version (opt):   ";
        let ver_input = form.version.render(39, ver_selected);
        let ver_line = format!("{}{}", ver_prompt, ver_input);

        let name_selected = form.active_field == crate::terminal::forms::CreateInstanceFormField::InstanceName;
        let name_prompt = "  Instance Name:   ";
        let name_input = form.instance_name.render(39, name_selected);
        let name_line = format!("{}{}", name_prompt, name_input);

        let rows = vec![
            DialogRow::Empty,
            DialogRow::Text("\x1b[1;37m CREATE NEW INSTANCE \x1b[0m".to_string(), Alignment::Center),
            DialogRow::Empty,
            DialogRow::Text(pkg_line, Alignment::Left),
            DialogRow::Empty,
            DialogRow::Text(ver_line, Alignment::Left),
            DialogRow::Empty,
            DialogRow::Text(name_line, Alignment::Left),
            DialogRow::Empty,
            DialogRow::FormButtons {
                submit_selected: form.active_field == crate::terminal::forms::CreateInstanceFormField::Submit,
                cancel_selected: form.active_field == crate::terminal::forms::CreateInstanceFormField::Cancel,
            },
            DialogRow::Empty,
        ];

        regions.push(TouchRegion {
            bounds_x: (start_x + 23)..(start_x + 23 + 39),
            bounds_y: (start_y + 4)..(start_y + 5),
            z_index: 1,
            action: ClickAction::ClickFormField(0, start_x + 23),
        });
        regions.push(TouchRegion {
            bounds_x: (start_x + 23)..(start_x + 23 + 39),
            bounds_y: (start_y + 6)..(start_y + 7),
            z_index: 1,
            action: ClickAction::ClickFormField(1, start_x + 23),
        });
        regions.push(TouchRegion {
            bounds_x: (start_x + 23)..(start_x + 23 + 39),
            bounds_y: (start_y + 8)..(start_y + 9),
            z_index: 1,
            action: ClickAction::ClickFormField(2, start_x + 23),
        });

        let actual_width = get_dialog_width(&rows, dialog_width);

        if form.version.is_open {
            let total_opts = form.version.options.len();
            let window_size = 6;
            for window_idx in 0..window_size {
                let opt_idx = window_idx;
                if opt_idx < total_opts {
                    regions.push(TouchRegion {
                        bounds_x: (start_x + 23)..(start_x + 23 + 39),
                        bounds_y: (start_y + 7 + window_idx)..(start_y + 8 + window_idx),
                        z_index: 2,
                        action: ClickAction::SelectDropdownOption(opt_idx),
                    });
                }
            }
        } else {
            let inner_width = actual_width.saturating_sub(2);
            let left_padding = inner_width.saturating_sub(30) / 2;
            regions.push(TouchRegion {
                bounds_x: (start_x + 1 + left_padding)..(start_x + 1 + left_padding + 10),
                bounds_y: (start_y + 10)..(start_y + 11),
                z_index: 1,
                action: ClickAction::FormSubmitActive,
            });
            regions.push(TouchRegion {
                bounds_x: (start_x + 1 + left_padding + 20)..(start_x + 1 + left_padding + 30),
                bounds_y: (start_y + 10)..(start_y + 11),
                z_index: 1,
                action: ClickAction::FormCancelActive,
            });
        }

        let (w, h, lines) = draw_dialog(actual_width, &rows);
        return Some((w, h, lines));
    }

    // 6. Form: UpdateInstanceForm
    if let Some(ActiveForm::UpdateInstance(ref form)) = mgr.active_form {
        let ver_selected = form.active_field == crate::terminal::forms::UpdateInstanceFormField::Version;
        let ver_prompt = "  Update to:       ";
        let ver_input = form.version.render(39, ver_selected);
        let ver_line = format!("{}{}", ver_prompt, ver_input);

        let target_name = mgr.instances.get(mgr.selected_instance_index).map(|p| p.name.as_deref().unwrap_or(&p.id)).unwrap_or("—");

        let rows = vec![
            DialogRow::Empty,
            DialogRow::Text("\x1b[1;37m UPDATE INSTANCE VERSION \x1b[0m".to_string(), Alignment::Center),
            DialogRow::Empty,
            DialogRow::Text(format!("  Instance:        {}", target_name), Alignment::Left),
            DialogRow::Empty,
            DialogRow::Text(ver_line, Alignment::Left),
            DialogRow::Empty,
            DialogRow::FormButtons {
                submit_selected: form.active_field == crate::terminal::forms::UpdateInstanceFormField::Submit,
                cancel_selected: form.active_field == crate::terminal::forms::UpdateInstanceFormField::Cancel,
            },
            DialogRow::Empty,
        ];

        regions.push(TouchRegion {
            bounds_x: (start_x + 23)..(start_x + 23 + 39),
            bounds_y: (start_y + 6)..(start_y + 7),
            z_index: 1,
            action: ClickAction::ClickFormField(0, start_x + 23),
        });

        let actual_width = get_dialog_width(&rows, dialog_width);

        if form.version.is_open {
            let total_opts = form.version.options.len();
            let window_size = 6;
            for window_idx in 0..window_size {
                let opt_idx = window_idx;
                if opt_idx < total_opts {
                    regions.push(TouchRegion {
                        bounds_x: (start_x + 23)..(start_x + 23 + 39),
                        bounds_y: (start_y + 7 + window_idx)..(start_y + 8 + window_idx),
                        z_index: 2,
                        action: ClickAction::SelectDropdownOption(opt_idx),
                    });
                }
            }
        } else {
            let inner_width = actual_width.saturating_sub(2);
            let left_padding = inner_width.saturating_sub(30) / 2;
            regions.push(TouchRegion {
                bounds_x: (start_x + 1 + left_padding)..(start_x + 1 + left_padding + 10),
                bounds_y: (start_y + 8)..(start_y + 9),
                z_index: 1,
                action: ClickAction::FormSubmitActive,
            });
            regions.push(TouchRegion {
                bounds_x: (start_x + 1 + left_padding + 20)..(start_x + 1 + left_padding + 30),
                bounds_y: (start_y + 8)..(start_y + 9),
                z_index: 1,
                action: ClickAction::FormCancelActive,
            });
        }

        let (w, h, lines) = draw_dialog(actual_width, &rows);
        return Some((w, h, lines));
    }

    // 7. Form: PortVariablesForm
    if let Some(ActiveForm::PortVariables(ref form)) = mgr.active_form {
        let mut rows = vec![
            DialogRow::Empty,
            DialogRow::Text("\x1b[1;37m CONFIGURE PORT ROUTING \x1b[0m".to_string(), Alignment::Center),
            DialogRow::Empty,
        ];

        for (idx, var) in form.variables.iter().enumerate() {
            let selected = form.active_index == idx;
            let label_part = format!("  {:<16}: ", var.label);
            let input_part = var.field.render(39, selected);
            rows.push(DialogRow::Text(format!("{}{}", label_part, input_part), Alignment::Left));
            rows.push(DialogRow::Empty);

            regions.push(TouchRegion {
                bounds_x: (start_x + 21)..(start_x + 21 + 39),
                bounds_y: (start_y + 3 + idx * 2)..(start_y + 4 + idx * 2),
                z_index: 1,
                action: ClickAction::ClickFormField(idx, start_x + 21),
            });
        }

        rows.push(DialogRow::FormButtons {
            submit_selected: form.active_index == form.variables.len(),
            cancel_selected: form.active_index == form.variables.len() + 1,
        });
        rows.push(DialogRow::Empty);

        let actual_width = get_dialog_width(&rows, dialog_width);
        let inner_width = actual_width.saturating_sub(2);
        let left_padding = inner_width.saturating_sub(30) / 2;
        let buttons_y = start_y + 3 + form.variables.len() * 2;
        regions.push(TouchRegion {
            bounds_x: (start_x + 1 + left_padding)..(start_x + 1 + left_padding + 10),
            bounds_y: (buttons_y)..(buttons_y + 1),
            z_index: 1,
            action: ClickAction::FormSubmitActive,
        });
        regions.push(TouchRegion {
            bounds_x: (start_x + 1 + left_padding + 20)..(start_x + 1 + left_padding + 30),
            bounds_y: (buttons_y)..(buttons_y + 1),
            z_index: 1,
            action: ClickAction::FormCancelActive,
        });

        let (w, h, lines) = draw_dialog(actual_width, &rows);
        return Some((w, h, lines));
    }

    None
}
