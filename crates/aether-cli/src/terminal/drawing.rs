use std::time::{SystemTime, UNIX_EPOCH};
use crate::types;
use crate::terminal::{TerminalManager, SettingsFocus};
use crate::terminal::utils::{StringExt, strip_ansi, gradient_bar_segment, gradient_color};

impl TerminalManager {
    pub(crate) fn format_rss( &self, kb: u64 ) -> String
    {
        if( kb < 1024 )
        {
            format!( "{}K", kb )
        }
        else
        {
            let mb = kb as f64 / 1024.0;

            if( mb < 1024.0 )
            {
                format!( "{:.1}M", mb )
            }
            else
            {
                let gb = mb / 1024.0;
                format!( "{:.1}G", gb )
            }
        }
    }

    pub(crate) fn format_connection_line_colored( &self, conn: &types::ConnectionInfo, width: usize ) -> String
    {
        let proto_str = conn.protocol.chars().take( 5 ).collect::<String>().pad_end( 5 );
        let other_widths = 5 + 11 + 3;
        let addr_width = width.saturating_sub( other_widths ).max( 10 );
        let local_width = addr_width / 2;
        let remote_width = addr_width.saturating_sub( local_width );

        let local_str = conn.local.chars().take( local_width ).collect::<String>().pad_end( local_width );
        let remote_str = conn.remote.chars().take( remote_width ).collect::<String>().pad_end( remote_width );
        let mut state_colored = conn.state.clone();

        if( conn.state == "LISTEN" )
        {
            state_colored = "\x1b[32mLISTEN\x1b[0m".to_string();
        }
        else if( conn.state == "ESTABLISHED" )
        {
            state_colored = "\x1b[1m\x1b[32mESTABLISHED\x1b[22m\x1b[0m".to_string();
        }
        else if( conn.state == "UDP" )
        {
            state_colored = "\x1b[36mUDP\x1b[0m".to_string();
        }
        else if( conn.state.contains( "WAIT" ) || conn.state == "CLOSE" )
        {
            state_colored = format!( "\x1b[33m{}\x1b[0m", conn.state );
        }

        let state_str = format!( "{}{}", state_colored, " ".repeat( 11usize.saturating_sub( conn.state.len() )));

        format!( "{} {} {} {}", proto_str, local_str, remote_str, state_str )
    }

    pub(crate) fn format_first_column(
        &self,
        is_selected: bool,
        text: &str,
        width: usize,
    ) -> String
    {
        let prefix = if is_selected { "·" } else { " " };
        format!(
            "{}{}",
            prefix,
            text.chars().take( width.saturating_sub( 1 ) ).collect::<String>()
        ).pad_end( width )
    }

    pub(crate) fn finalize_row_line(
        &self,
        is_selected: bool,
        row_str: &str,
        width: usize,
    ) -> String
    {
        if is_selected
        {
            let row_trimmed = row_str.trim_end();
            let row_truncated = self.truncate_ansi( row_trimmed, width );
            let visible_len = strip_ansi( &row_truncated ).chars().count();
            let pad_len = width.saturating_sub( visible_len );
            let row_restored = row_truncated.replace("\x1b[0m", "\x1b[0m\x1b[1;36m");
            format!( "\x1b[1;36m{}{}\x1b[0m", row_restored, " ".repeat( pad_len ) )
        }
        else
        {
            self.truncate_ansi( row_str, width ).pad_end( width )
        }
    }

    pub(crate) fn format_more_indicator(
        &self,
        count: usize,
        is_above: bool,
        width: usize,
    ) -> String
    {
        let suffix = if is_above { "above" } else { "below" };
        let plain_text = format!( "--- {} {} ---", count, suffix );
        let text = format!( "\x1b[90m--- {} {} ---\x1b[0m", count, suffix );
        let pad_left = ( width.saturating_sub( plain_text.chars().count() ) ) / 2;
        let line = format!( "{}{}", " ".repeat( pad_left ), text );
        self.truncate_ansi( &line, width ).pad_end( width )
    }

    pub(crate) fn check_paginator(
        &self,
        i: usize,
        scroll_offset: usize,
        view_height: usize,
        total_items: usize,
        width: usize,
    ) -> Option<String> {
        if scroll_offset > 0 && i == 0 {
            Some(self.format_more_indicator(scroll_offset + 1, true, width))
        } else if total_items > scroll_offset + view_height && i == view_height - 1 {
            let remaining = total_items - (scroll_offset + view_height - 1);
            Some(self.format_more_indicator(remaining, false, width))
        } else {
            None
        }
    }

    pub(crate) fn truncate_ansi( &self, str_val: &str, limit: usize ) -> String
    {
        let mut result = String::new();
        let mut visible_count = 0;
        let mut chars = str_val.chars().peekable();

        while let Some( c ) = chars.next()
        {
            if( c == '\x1b' )
            {
                result.push( c );

                while let Some( &next_c ) = chars.peek()
                {
                    result.push( next_c );
                    chars.next();

                    if( next_c.is_ascii_alphabetic() )
                    {
                        break;
                    }
                }
            }
            else
            {
                if( visible_count < limit )
                {
                    result.push( c );
                    visible_count += 1;
                }
            }
        }

        result
    }

    pub(crate) fn draw_generic_bar( &self, prefix: &str, suffix: &str, percentage: f64, width: usize, fallback: &str ) -> String
    {
        let bar_width = width.saturating_sub( prefix.len() ).saturating_sub( suffix.len() );
        if( bar_width == 0 )
        {
            return fallback.to_string();
        }
        let filled = (( percentage / 100.0 ) * bar_width as f64 ).round() as usize;
        let filled = filled.min( bar_width );
        let empty = bar_width - filled;
        let bar_str = gradient_bar_segment( filled, bar_width );
        format!( "{}{}{}{}", prefix, bar_str, " ".repeat( empty ), suffix )
    }    pub(crate) fn draw_ram_bar( &self, prefix: &str, suffix: &str, active_percent: f64, reclaimable_percent: f64, width: usize, fallback: &str ) -> String
    {
        let bar_width = width.saturating_sub( prefix.len() ).saturating_sub( suffix.len() );
        if( bar_width == 0 )
        {
            return fallback.to_string();
        }
        let filled_active = (( active_percent / 100.0 ) * bar_width as f64 ).round() as usize;
        let filled_active = filled_active.min( bar_width );

        let total_percent = active_percent + reclaimable_percent;
        let filled_total = (( total_percent / 100.0 ) * bar_width as f64 ).round() as usize;
        let filled_total = filled_total.min( bar_width );

        let filled_reclaimable = filled_total.saturating_sub( filled_active );
        let empty = bar_width - filled_total;

        let active_bar = gradient_bar_segment( filled_active, bar_width );
        let reclaimable_bar = "\x1b[90m≡\x1b[0m".repeat( filled_reclaimable );

        format!( "{}{}{}{}{}", prefix, active_bar, reclaimable_bar, " ".repeat( empty ), suffix )
    }

    pub(crate) fn draw_bar( &self, label: &str, percentage: f64, width: usize, show_percentage: bool ) -> String
    {
        let prefix = format!( "{}[", label );
        let suffix = if( show_percentage )
        {
            format!( "] {:>4}%", percentage.ceil() as usize )
        }
        else
        {
            "]".to_string()
        };
        let fallback = if( show_percentage )
        {
            format!( "{}{:>4}%", label, percentage.ceil() as usize )
        }
        else
        {
            label.to_string()
        };
        self.draw_generic_bar( &prefix, &suffix, percentage, width, &fallback )
    }

    pub(crate) fn draw_disk_bar( &self, mount_point: &str, used_gb: f64, total_gb: f64, percentage: f64, width: usize ) -> String
    {
        let prefix = format!( "{}[", mount_point );
        let suffix = format!( "] {:.0}G/{:.0}G", used_gb, total_gb );
        let fallback = format!( "{} {:.0}G/{:.0}G", mount_point, used_gb, total_gb );
        self.draw_generic_bar( &prefix, &suffix, percentage, width, &fallback )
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
        let mut lines = Vec::new();

        if( width == 0 ){ return lines }

        let latest_time = if let Some( last ) = samples.last()
        {
            last.timestamp
        }
        else
        {
            SystemTime::now()
                .duration_since( UNIX_EPOCH )
                .unwrap_or_default()
                .as_millis() as u64
        };

        let bucket_size_ms = ( w_sec * 1000 ) as f64 / ( if( width > 1 ){ width - 1 } else { 1 } ) as f64;
        let mut chart_data = vec![ 0.0; width ];
        let mut has_data = vec![ false; width ];

        for c in 0..width
        {
            let target_time = latest_time as f64 - ( width - 1 - c ) as f64 * bucket_size_ms;
            let mut s1: Option<&types::UsageSample> = None;
            let mut s2: Option<&types::UsageSample> = None;

            for s in samples
            {
                if( s.timestamp as f64 <= target_time )
                {
                    if( s1.is_none() || s.timestamp > s1.unwrap().timestamp )
                    {
                        s1 = Some( s );
                    }
                }

                if( s.timestamp as f64 >= target_time )
                {
                    if( s2.is_none() || s.timestamp < s2.unwrap().timestamp )
                    {
                        s2 = Some( s );
                    }
                }
            }

            if let ( Some( val1 ), Some( val2 )) = ( s1, s2 )
            {
                has_data[c] = true;

                if( val1.timestamp == val2.timestamp )
                {
                    chart_data[c] = if( value_key == "cpu" ){ val1.cpu } else { val1.rss as f64 };
                }
                else
                {
                    let fraction = ( target_time - val1.timestamp as f64 ) / ( val2.timestamp as f64 - val1.timestamp as f64 );
                    let v1 = if( value_key == "cpu" ){ val1.cpu } else { val1.rss as f64 };
                    let v2 = if( value_key == "cpu" ){ val2.cpu } else { val2.rss as f64 };
                    chart_data[c] = v1 + fraction * ( v2 - v1 );
                }
            }
            else if let Some( val1 ) = s1
            {
                has_data[c] = true;
                chart_data[c] = if( value_key == "cpu" ){ val1.cpu } else { val1.rss as f64 };
            }
            else if let Some( val2 ) = s2
            {
                has_data[c] = true;
                chart_data[c] = if( value_key == "cpu" ){ val2.cpu } else { val2.rss as f64 };
            }
            else
            {
                chart_data[c] = 0.0;
                has_data[c] = false;
            }
        }

        let mut line = String::new();

        for c in 0..width
        {
            let val = chart_data[c];
            let present = has_data[c];

            if( !present )
            {
                line.push_str( "\x1b[90m≡\x1b[0m" );
            }
            else
            {
                let percent = if( max_val > 0.0 ){ ( val / max_val ) * 100.0 } else { 0.0 };
                let color_code = gradient_color( percent );
                line.push_str( &format!( "{}≡\x1b[0m", color_code ));
            }
        }

        lines.push( line );
        lines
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
