use crate::terminal::{TerminalManager, TouchRegion, ClickAction};
use crate::terminal::forms::{RegistryFormField, OrganizationFormField, SettingsFormField, ActiveForm};
use crate::terminal::dialog::{DialogRow, Alignment, draw_dialog, draw_confirm_dialog, get_dialog_width};

pub fn draw_dialog_content(
    mgr: &TerminalManager,
    start_x: usize,
    start_y: usize,
    dialog_width: usize,
    regions: &mut Vec<TouchRegion>,
) -> Option<(usize, usize, Vec<String>)> {
    if let Some(ref name) = mgr.confirm_delete_registry {
        let title = " DELETE NPM REGISTRY ";
        let prompt = "Are you sure you want to delete this registry?";
        let target_name = format!("Registry: {}", name);

        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, prompt,
            mgr.confirm_delete_registry_yes,
            ClickAction::ConfirmDeleteRegistry(true), ClickAction::ConfirmDeleteRegistry(false),
            regions
        );
        return Some((w, h, lines));
    }

    if let Some(ref scope) = mgr.confirm_delete_org {
        let title = " DELETE SCOPE MAPPING ";
        let prompt = "Are you sure you want to delete this scope mapping?";
        let target_name = format!("Scope: {}", scope);

        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, prompt,
            mgr.confirm_delete_org_yes,
            ClickAction::ConfirmDeleteOrg(true), ClickAction::ConfirmDeleteOrg(false),
            regions
        );
        return Some((w, h, lines));
    }

    if let Some(ActiveForm::Registry(ref form)) = mgr.active_form {
        let name_selected = form.active_field == RegistryFormField::Name;
        let name_prompt = "  Registry Name:  ";
        let name_input = form.name.render(40, name_selected);
        let name_line = format!("{}{}", name_prompt, name_input);

        let url_selected = form.active_field == RegistryFormField::Url;
        let url_prompt = "  Registry URL:   ";
        let url_input = form.url.render(40, url_selected);
        let url_line = format!("{}{}", url_prompt, url_input);

        let tok_selected = form.active_field == RegistryFormField::Token;
        let tok_prompt = "  Auth Token:     ";
        let tok_input = form.token.render(40, tok_selected);
        let tok_line = format!("{}{}", tok_prompt, tok_input);

        let rows = vec![
            DialogRow::Empty,
            DialogRow::Text("\x1b[1;37m ADD NEW NPM REGISTRY \x1b[0m".to_string(), Alignment::Center),
            DialogRow::Empty,
            DialogRow::Text(name_line, Alignment::Left),
            DialogRow::Empty,
            DialogRow::Text(url_line, Alignment::Left),
            DialogRow::Empty,
            DialogRow::Text(tok_line, Alignment::Left),
            DialogRow::Empty,
            DialogRow::Empty,
            DialogRow::FormButtons {
                submit_selected: form.active_field == RegistryFormField::Submit,
                cancel_selected: form.active_field == RegistryFormField::Cancel,
            },
            DialogRow::Empty,
        ];

        regions.push(TouchRegion {
            bounds_x: (start_x + 22)..(start_x + 22 + 40),
            bounds_y: (start_y + 4)..(start_y + 5),
            z_index: 1,
            action: ClickAction::ClickFormField(0, start_x + 22),
        });
        regions.push(TouchRegion {
            bounds_x: (start_x + 22)..(start_x + 22 + 40),
            bounds_y: (start_y + 6)..(start_y + 7),
            z_index: 1,
            action: ClickAction::ClickFormField(1, start_x + 22),
        });
        regions.push(TouchRegion {
            bounds_x: (start_x + 22)..(start_x + 22 + 40),
            bounds_y: (start_y + 8)..(start_y + 9),
            z_index: 1,
            action: ClickAction::ClickFormField(2, start_x + 22),
        });

        let actual_width = get_dialog_width(&rows, dialog_width);
        let inner_width = actual_width.saturating_sub(2);
        let left_padding = inner_width.saturating_sub(30) / 2;
        regions.push(TouchRegion {
            bounds_x: (start_x + 1 + left_padding)..(start_x + 1 + left_padding + 10),
            bounds_y: (start_y + 11)..(start_y + 12),
            z_index: 1,
            action: ClickAction::FormSubmitActive,
        });
        regions.push(TouchRegion {
            bounds_x: (start_x + 1 + left_padding + 20)..(start_x + 1 + left_padding + 30),
            bounds_y: (start_y + 11)..(start_y + 12),
            z_index: 1,
            action: ClickAction::FormCancelActive,
        });

        let (w, h, lines) = draw_dialog(actual_width, &rows);
        return Some((w, h, lines));
    }

    if let Some(ActiveForm::Org(ref form)) = mgr.active_form {
        let scope_selected = form.active_field == OrganizationFormField::Scope;
        let scope_prompt = "  Scope Name:      ";
        let scope_input = form.scope.render(39, scope_selected);
        let scope_line = format!("{}{}", scope_prompt, scope_input);

        let reg_selected = form.active_field == OrganizationFormField::RegistryName;
        let reg_prompt = "  Target Registry: ";
        let reg_input = form.registry_name.render(39, reg_selected);
        let reg_line = format!("{}{}", reg_prompt, reg_input);

        let mut rows = Vec::new();
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Text("\x1b[1;37m ADD NEW ORGANIZATION SCOPE MAP \x1b[0m".to_string(), Alignment::Center));
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Text(scope_line, Alignment::Left));
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Text(reg_line, Alignment::Left));

        let get_overlay = |idx: usize| -> Option<String> {
            if form.registry_name.is_open && idx < form.registry_name.options.len() {
                Some(form.registry_name.render_option(idx, 39))
            } else {
                None
            }
        };

        if let Some(opt_str) = get_overlay(0) {
            rows.push(DialogRow::Text(format!("{}{}", " ".repeat(19), opt_str), Alignment::Left));
        } else {
            rows.push(DialogRow::Empty);
        }

        if let Some(opt_str) = get_overlay(1) {
            rows.push(DialogRow::Text(format!("{}{}", " ".repeat(19), opt_str), Alignment::Left));
        } else {
            rows.push(DialogRow::Empty);
        }

        if let Some(opt_str) = get_overlay(2) {
            rows.push(DialogRow::Text(format!("{}{}", " ".repeat(19), opt_str), Alignment::Left));
        } else {
            rows.push(DialogRow::FormButtons {
                submit_selected: form.active_field == OrganizationFormField::Submit,
                cancel_selected: form.active_field == OrganizationFormField::Cancel,
            });
        }

        if let Some(opt_str) = get_overlay(3) {
            rows.push(DialogRow::Text(format!("{}{}", " ".repeat(19), opt_str), Alignment::Left));
        } else {
            rows.push(DialogRow::Empty);
        }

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
            action: ClickAction::ClickFormField(1, 0),
        });

        let actual_width = get_dialog_width(&rows, dialog_width);

        if form.registry_name.is_open {
            for idx in 0..form.registry_name.options.len() {
                regions.push(TouchRegion {
                    bounds_x: (start_x + 23)..(start_x + 23 + 39),
                    bounds_y: (start_y + 7 + idx)..(start_y + 8 + idx),
                    z_index: 2,
                    action: ClickAction::SelectDropdownOption(idx),
                });
            }
        } else {
            let inner_width = actual_width.saturating_sub(2);
            let left_padding = inner_width.saturating_sub(30) / 2;
            regions.push(TouchRegion {
                bounds_x: (start_x + 1 + left_padding)..(start_x + 1 + left_padding + 10),
                bounds_y: (start_y + 9)..(start_y + 10),
                z_index: 1,
                action: ClickAction::FormSubmitActive,
            });
            regions.push(TouchRegion {
                bounds_x: (start_x + 1 + left_padding + 20)..(start_x + 1 + left_padding + 30),
                bounds_y: (start_y + 9)..(start_y + 10),
                z_index: 1,
                action: ClickAction::FormCancelActive,
            });
        }

        let (w, h, lines) = draw_dialog(actual_width, &rows);
        return Some((w, h, lines));
    }

    if let Some(ActiveForm::Settings(ref form)) = mgr.active_form {
        let runtime_selected = form.active_field == SettingsFormField::Runtime;
        let runtime_prompt = "  Container Runtime:    ";
        let runtime_input = form.runtime.render(40, runtime_selected);
        let runtime_line = format!("{}{}", runtime_prompt, runtime_input);

        let api_selected = form.active_field == SettingsFormField::ApiBind;
        let api_prompt = "  API Bind Address:     ";
        let api_input = form.api_bind.render(40, api_selected);
        let api_line = format!("{}{}", api_prompt, api_input);

        let inst_selected = form.active_field == SettingsFormField::InstancesPath;
        let inst_prompt = "  Instances Path:       ";
        let inst_input = form.instances_path.render(40, inst_selected);
        let inst_line = format!("{}{}", inst_prompt, inst_input);

        let cpu_selected = form.active_field == SettingsFormField::CpuLimit;
        let cpu_prompt = "  Default CPU Limit:    ";
        let cpu_input = form.cpu_limit.render(40, cpu_selected);
        let cpu_line = format!("{}{}", cpu_prompt, cpu_input);

        let mem_selected = form.active_field == SettingsFormField::MemoryLimit;
        let mem_prompt = "  Default Memory Limit: ";
        let mem_input = form.memory_limit.render(40, mem_selected);
        let mem_line = format!("{}{}", mem_prompt, mem_input);

        let mut rows = Vec::new();
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Text("\x1b[1;37m EDIT DAEMON CONFIGURATION \x1b[0m".to_string(), Alignment::Center));
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Text(runtime_line, Alignment::Left));

        let get_overlay = |idx: usize| -> Option<String> {
            if form.runtime.is_open && idx < form.runtime.options.len() {
                Some(form.runtime.render_option(idx, 40))
            } else {
                None
            }
        };

        if let Some(opt_str) = get_overlay(0) {
            rows.push(DialogRow::Text(format!("{}{}", " ".repeat(24), opt_str), Alignment::Left));
        } else {
            rows.push(DialogRow::Empty);
        }

        if let Some(opt_str) = get_overlay(1) {
            rows.push(DialogRow::Text(format!("{}{}", api_prompt, opt_str), Alignment::Left));
        } else {
            rows.push(DialogRow::Text(api_line, Alignment::Left));
        }

        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Text(inst_line, Alignment::Left));
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Text(cpu_line, Alignment::Left));
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Text(mem_line, Alignment::Left));
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::Empty);
        rows.push(DialogRow::FormButtons {
            submit_selected: form.active_field == SettingsFormField::Submit,
            cancel_selected: form.active_field == SettingsFormField::Cancel,
        });
        rows.push(DialogRow::Empty);

        regions.push(TouchRegion {
            bounds_x: (start_x + 28)..(start_x + 28 + 40),
            bounds_y: (start_y + 4)..(start_y + 5),
            z_index: 1,
            action: ClickAction::ClickFormField(0, 0),
        });

        let actual_width = get_dialog_width(&rows, dialog_width);

        if form.runtime.is_open {
            for idx in 0..form.runtime.options.len() {
                regions.push(TouchRegion {
                    bounds_x: (start_x + 28)..(start_x + 28 + 40),
                    bounds_y: (start_y + 5 + idx)..(start_y + 6 + idx),
                    z_index: 2,
                    action: ClickAction::SelectDropdownOption(idx),
                });
            }
        } else {
            regions.push(TouchRegion {
                bounds_x: (start_x + 28)..(start_x + 28 + 40),
                bounds_y: (start_y + 6)..(start_y + 7),
                z_index: 1,
                action: ClickAction::ClickFormField(1, start_x + 28),
            });
            regions.push(TouchRegion {
                bounds_x: (start_x + 28)..(start_x + 28 + 40),
                bounds_y: (start_y + 8)..(start_y + 9),
                z_index: 1,
                action: ClickAction::ClickFormField(2, start_x + 28),
            });
            regions.push(TouchRegion {
                bounds_x: (start_x + 28)..(start_x + 28 + 40),
                bounds_y: (start_y + 10)..(start_y + 11),
                z_index: 1,
                action: ClickAction::ClickFormField(3, start_x + 28),
            });
            regions.push(TouchRegion {
                bounds_x: (start_x + 28)..(start_x + 28 + 40),
                bounds_y: (start_y + 12)..(start_y + 13),
                z_index: 1,
                action: ClickAction::ClickFormField(4, start_x + 28),
            });

            let inner_width = actual_width.saturating_sub(2);
            let left_padding = inner_width.saturating_sub(30) / 2;
            regions.push(TouchRegion {
                bounds_x: (start_x + 1 + left_padding)..(start_x + 1 + left_padding + 10),
                bounds_y: (start_y + 15)..(start_y + 16),
                z_index: 1,
                action: ClickAction::FormSubmitActive,
            });
            regions.push(TouchRegion {
                bounds_x: (start_x + 1 + left_padding + 20)..(start_x + 1 + left_padding + 30),
                bounds_y: (start_y + 15)..(start_y + 16),
                z_index: 1,
                action: ClickAction::FormCancelActive,
            });
        }

        let (w, h, lines) = draw_dialog(actual_width, &rows);
        return Some((w, h, lines));
    }

    None
}
