use crate::types;
use crate::terminal::{TerminalManager, SettingsFocus};
use webergency_stack_core::cli::tui::{
    draw_timestamped_history_bar, finalize_row_cyan, format_connection_line_colored,
    format_first_column_padded, format_rss_kb,
};

impl TerminalManager {
    pub(crate) fn format_rss( &self, kb: u64 ) -> String
    {
        format_rss_kb( kb )
    }

    pub(crate) fn format_connection_line_colored( &self, conn: &types::ConnectionInfo, width: usize ) -> String
    {
        format_connection_line_colored( &conn.protocol, &conn.local, &conn.remote, &conn.state, width )
    }

    pub(crate) fn format_first_column(
        &self,
        is_selected: bool,
        text: &str,
        width: usize,
    ) -> String
    {
        format_first_column_padded( is_selected, text, width )
    }

    pub(crate) fn finalize_row_line(
        &self,
        is_selected: bool,
        row_str: &str,
        width: usize,
    ) -> String
    {
        finalize_row_cyan( is_selected, row_str, width )
    }

    pub(crate) fn draw_history_chart(
        &self,
        samples: &[types::UsageSample],
        value_key: &str,
        width: usize,
        _height: usize,
        max_val: f64,
        w_sec: u64
    ) -> Vec<String>
    {
        let points: Vec<(u64, f64)> = samples
            .iter()
            .map( |s| ( s.timestamp, if value_key == "cpu" { s.cpu } else { s.rss as f64 } ) )
            .collect();
        draw_timestamped_history_bar( &points, width, max_val, w_sec )
    }

    pub(crate) fn handle_settings_up( &mut self )
    {
        match self.settings_focus {
            SettingsFocus::RegistriesList => {
                if( self.selected_registry_index > 0 )
                {
                    self.selected_registry_index -= 1;
                }
                else
                {
                    self.settings_focus = SettingsFocus::OrganizationsAdd;
                }
            }
            SettingsFocus::RegistriesAdd => {
                if( !self.npm_registries.is_empty() )
                {
                    self.settings_focus = SettingsFocus::RegistriesList;
                    self.selected_registry_index = self.npm_registries.len() - 1;
                }
                else
                {
                    self.settings_focus = SettingsFocus::OrganizationsAdd;
                }
            }
            SettingsFocus::OrganizationsList => {
                if( self.selected_org_index > 0 )
                {
                    self.selected_org_index -= 1;
                }
                else
                {
                    self.settings_focus = SettingsFocus::RegistriesAdd;
                }
            }
            SettingsFocus::OrganizationsAdd => {
                if( !self.npm_organizations.is_empty() )
                {
                    self.settings_focus = SettingsFocus::OrganizationsList;
                    self.selected_org_index = self.npm_organizations.len() - 1;
                }
                else
                {
                    self.settings_focus = SettingsFocus::RegistriesAdd;
                }
            }
        }
    }

    pub(crate) fn handle_settings_down( &mut self )
    {
        match self.settings_focus {
            SettingsFocus::RegistriesList => {
                if( self.selected_registry_index + 1 < self.npm_registries.len() )
                {
                    self.selected_registry_index += 1;
                }
                else
                {
                    self.settings_focus = SettingsFocus::RegistriesAdd;
                }
            }
            SettingsFocus::RegistriesAdd => {
                if( !self.npm_organizations.is_empty() )
                {
                    self.settings_focus = SettingsFocus::OrganizationsList;
                    self.selected_org_index = 0;
                }
                else
                {
                    self.settings_focus = SettingsFocus::OrganizationsAdd;
                }
            }
            SettingsFocus::OrganizationsList => {
                if( self.selected_org_index + 1 < self.npm_organizations.len() )
                {
                    self.selected_org_index += 1;
                }
                else
                {
                    self.settings_focus = SettingsFocus::OrganizationsAdd;
                }
            }
            SettingsFocus::OrganizationsAdd => {
                if( !self.npm_registries.is_empty() )
                {
                    self.settings_focus = SettingsFocus::RegistriesList;
                    self.selected_registry_index = 0;
                }
                else
                {
                    self.settings_focus = SettingsFocus::RegistriesAdd;
                }
            }
        }
    }
}
