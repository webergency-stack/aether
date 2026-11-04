use crate::terminal::TerminalManager;
use crate::terminal::utils::StringExt;

pub fn draw_screen(mgr: &mut TerminalManager, width: usize, height: usize) -> String {
    let mut buffer = String::new();

    // Row layout:
    // Row 0: Header
    // Row 1 to height - 2: Log contents
    // Row height - 1: Footer / Search / Dialog

    let view_height = height.saturating_sub(2);
    let log_len = mgr.inspect_log_lines.len();

    // 1. Calculate / Clamp Scroll Offset
    let max_scroll = log_len.saturating_sub(view_height);
    if mgr.inspect_scroll_offset > max_scroll {
        mgr.inspect_scroll_offset = max_scroll;
    }

    let start_idx = log_len.saturating_sub(view_height).saturating_sub(mgr.inspect_scroll_offset);
    let end_idx = (start_idx + view_height).min(log_len);

    // 2. Draw Header
    let instance_id = mgr.instances.get(mgr.selected_instance_index).map(|p| p.id.as_str()).unwrap_or("Unknown");
    let instance_name = mgr.format_instance_display_name(instance_id);
    let mut header_text = format!(" │ LOG INSPECTOR: {} ({} lines) ", instance_name, log_len);
    
    if !mgr.inspect_search_query.is_empty() {
        let match_count = mgr.inspect_search_results.len();
        if match_count > 0 {
            header_text.push_str(&format!("│ Search: '{}' (Match {}/{}) ", mgr.inspect_search_query, mgr.inspect_search_index + 1, match_count));
        } else {
            header_text.push_str(&format!("│ Search: '{}' (No matches) ", mgr.inspect_search_query));
        }
    }
    
    header_text.push_str("│ [Esc]/[q] Exit │ [/] Search │ [n/N] Next/Prev │ [t] Go to Date │");

    let header_line = format!("\x1b[1;37;44m{}\x1b[0m", header_text.pad_end(width));
    buffer.push_str(&header_line);
    buffer.push_str("\x1b[K\r\n");

    // 3. Draw Log Contents
    for idx in start_idx..end_idx {
        let line = &mgr.inspect_log_lines[idx];
        
        // Strip carriage returns or trailing spaces
        let line_cleaned = line.replace('\r', "");
        
        // Truncate to width first to avoid slicing ansi escape color blocks later
        let line_stripped = crate::terminal::utils::strip_ansi(&line_cleaned);
        let truncated_plain = if line_stripped.chars().count() > width {
            line_stripped.chars().take(width).collect::<String>()
        } else {
            line_stripped.clone()
        };

        // Apply highlights for search matches
        let mut rendered_line = truncated_plain;
        if !mgr.inspect_search_query.is_empty() {
            let query_lower = mgr.inspect_search_query.to_lowercase();
            let line_lower = rendered_line.to_lowercase();
            
            if let Some(pos) = line_lower.find(&query_lower) {
                // Determine if this is the currently selected search match
                let is_current_match = mgr.inspect_search_results.get(mgr.inspect_search_index)
                    .map(|&m_idx| m_idx == idx)
                    .unwrap_or(false);

                let highlight_color = if is_current_match {
                    "\x1b[1;30;103m" // Black text on bright yellow background
                } else {
                    "\x1b[1;93m"     // Bright yellow text
                };

                let mut result = String::new();
                let mut last_pos = 0;
                
                // Highlight all matches in the line
                let mut current_search_idx = pos;
                while current_search_idx < rendered_line.len() {
                    let part_before = &rendered_line[last_pos..current_search_idx];
                    let match_part = &rendered_line[current_search_idx..current_search_idx + query_lower.len()];
                    
                    result.push_str(part_before);
                    result.push_str(highlight_color);
                    result.push_str(match_part);
                    result.push_str("\x1b[0m");

                    last_pos = current_search_idx + query_lower.len();
                    if let Some(next_pos) = line_lower[last_pos..].find(&query_lower) {
                        current_search_idx = last_pos + next_pos;
                    } else {
                        break;
                    }
                }
                result.push_str(&rendered_line[last_pos..]);
                rendered_line = result;
            }
        }

        // Draw line with padding
        let padding_chars = width.saturating_sub(crate::terminal::utils::strip_ansi(&rendered_line).chars().count());
        buffer.push_str(&rendered_line);
        if padding_chars > 0 {
            buffer.push_str(&" ".repeat(padding_chars));
        }
        buffer.push_str("\x1b[K\r\n");
    }

    // Fill empty lines if log has fewer lines than screen height
    let drawn_lines = end_idx - start_idx;
    if drawn_lines < view_height {
        for _ in drawn_lines..view_height {
            buffer.push_str(&" ".repeat(width));
            buffer.push_str("\x1b[K\r\n");
        }
    }

    // 4. Draw Footer / Search Mode / Date Dialog Overlay
    let footer_line = if mgr.is_inspect_search_mode {
        format!(" \x1b[1;92mSEARCH LOGS:\x1b[0m {}█", mgr.inspect_search_query)
    } else if let Some(edit_text) = &mgr.inspect_date_dialog {
        format!(" \x1b[1;93mGO TO DATE (Template: {}):\x1b[0m {}█ \x1b[90m{}\x1b[0m", mgr.inspect_date_template, edit_text, mgr.inspect_date_format_msg)
    } else {
        format!(" Position: Line {} to {} of {} (PageUp/Down or Up/Down arrows to scroll)", start_idx + 1, end_idx, log_len)
    };

    buffer.push_str(&mgr.truncate_ansi(&footer_line, width).pad_end(width));
    buffer.push_str("\x1b[K");

    buffer
}
