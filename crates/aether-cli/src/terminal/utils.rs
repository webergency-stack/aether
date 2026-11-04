
pub use aether_common::system::utils::format_duration_from_timestamp;

pub fn format_uptime( secs: u64 ) -> String
{
    if secs == 0
    {
        return "-".to_string();
    }
    let days = secs / ( 3600 * 24 );
    let hours = ( secs % ( 3600 * 24 )) / 3600;
    let mins = ( secs % 3600 ) / 60;
    let seconds = secs % 60;

    if days > 0
    {
        format!( "{}d{}h", days, hours )
    }
    else if hours > 0
    {
        format!( "{}h{}m", hours, mins )
    }
    else if mins > 0
    {
        format!( "{}m{}s", mins, seconds )
    }
    else
    {
        format!( "{}s", seconds )
    }
}

pub fn strip_ansi( s: &str ) -> String
{
    let mut result = String::new();
    let mut chars = s.chars().peekable();

    while let Some( c ) = chars.next()
    {
        if c == '\x1b'
        {
            while let Some( &next ) = chars.peek()
            {
                chars.next();

                if next.is_ascii_alphabetic()
                {
                    break;
                }
            }
        }
        else
        {
            result.push( c );
        }
    }

    result
}

pub trait StringExt
{
    fn pad_end( &self, len: usize ) -> String;
    fn pad_start( &self, len: usize ) -> String;
}

impl StringExt for str
{
    fn pad_end( &self, len: usize ) -> String
    {
        let visible_len = strip_ansi( self ).chars().count();

        if visible_len >= len
        {
            self.to_string()
        }
        else
        {
            format!( "{}{}", self, " ".repeat( len - visible_len ))
        }
    }

    fn pad_start( &self, len: usize ) -> String
    {
        let visible_len = strip_ansi( self ).chars().count();

        if visible_len >= len
        {
            self.to_string()
        }
        else
        {
            format!( "{}{}", " ".repeat( len - visible_len ), self )
        }
    }
}

impl StringExt for String
{
    fn pad_end( &self, len: usize ) -> String
    {
        self.as_str().pad_end( len )
    }

    fn pad_start( &self, len: usize ) -> String
    {
        self.as_str().pad_start( len )
    }
}

pub fn gradient_color(percentage: f64) -> String {
    let p = percentage.max(0.0).min(100.0);
    let (red, green) = if p < 50.0 {
        (((p / 50.0) * 255.0).round() as u8, 192)
    } else {
        (255, (((100.0 - p) / 50.0) * 192.0).round() as u8)
    };
    format!("\x1b[38;2;{};{};0m", red, green)
}

pub fn gradient_bar_segment(filled: usize, bar_width: usize) -> String {
    let mut bar_str = String::new();
    for i in 0..filled {
        let pos_percent = (i as f64 / bar_width as f64) * 100.0;
        let color_code = gradient_color(pos_percent);
        bar_str.push_str(&format!("{}≡\x1b[0m", color_code));
    }
    bar_str
}

pub fn calculate_scroll_offset(selected: usize, scroll_offset: &mut usize, view_height: usize, items_len: usize) {
    if selected < *scroll_offset {
        *scroll_offset = selected;
    } else if selected >= *scroll_offset + view_height {
        *scroll_offset = selected.saturating_sub(view_height) + 1;
    }
    *scroll_offset = (*scroll_offset).min(items_len.saturating_sub(view_height));
}

pub fn is_valid_timestamp_position(line: &str, start: usize, len: usize) -> bool {
    let prefix = &line[0..start];
    if !prefix.chars().all(|c| c == ' ' || c == '[' || c == ']') {
        return false;
    }
    if let Some(next_char) = line.chars().nth(start + len) {
        if next_char != ' ' && next_char != '[' && next_char != ']' {
            return false;
        }
    }
    true
}

pub fn find_timestamp_iso(line: &str) -> Option<usize> {
    if line.len() < 19 { return None; }
    for i in 0..=(line.len() - 19) {
        let sub = &line[i..i+19];
        let bytes = sub.as_bytes();
        if bytes[4] == b'-' && bytes[7] == b'-' && (bytes[10] == b' ' || bytes[10] == b'T') && bytes[13] == b':' && bytes[16] == b':' {
            if bytes[0..4].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[5..7].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[8..10].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[11..13].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[14..16].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[17..19].iter().all(|&b| b.is_ascii_digit()) {
                if is_valid_timestamp_position(line, i, 19) {
                    return Some(i);
                }
            }
        }
    }
    None
}

pub fn find_timestamp_clf(line: &str) -> Option<usize> {
    if line.len() < 20 { return None; }
    for i in 0..=(line.len() - 20) {
        let sub = &line[i..i+20];
        let bytes = sub.as_bytes();
        if bytes[2] == b'/' && bytes[6] == b'/' && bytes[11] == b':' && bytes[14] == b':' && bytes[17] == b':' {
            if bytes[0..2].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[7..11].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[12..14].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[15..17].iter().all(|&b| b.is_ascii_digit()) &&
               bytes[18..20].iter().all(|&b| b.is_ascii_digit()) {
                if is_valid_timestamp_position(line, i, 20) {
                    return Some(i);
                }
            }
        }
    }
    None
}

pub fn find_timestamp_syslog(line: &str) -> Option<usize> {
    if line.len() < 15 { return None; }
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    for i in 0..=(line.len() - 15) {
        let sub = &line[i..i+15];
        let bytes = sub.as_bytes();
        let month = &sub[0..3];
        if months.iter().any(|&m| m.eq_ignore_ascii_case(month)) {
            if bytes[3] == b' ' && (bytes[6] == b' ' || bytes[6].is_ascii_digit()) && bytes[9] == b':' && bytes[12] == b':' {
                if (bytes[4].is_ascii_digit() || bytes[4] == b' ') &&
                   bytes[5].is_ascii_digit() &&
                   bytes[7..9].iter().all(|&b| b.is_ascii_digit()) &&
                   bytes[10..12].iter().all(|&b| b.is_ascii_digit()) &&
                   bytes[13..15].iter().all(|&b| b.is_ascii_digit()) {
                    if is_valid_timestamp_position(line, i, 15) {
                        return Some(i);
                    }
                }
            }
        }
    }
    None
}

pub fn parse_any_date(target: &str) -> Option<chrono::NaiveDateTime> {
    let t = target.trim();
    if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S") {
        return Some(dt);
    }
    if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S") {
        return Some(dt);
    }
    if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(t, "%d/%b/%Y:%H:%M:%S") {
        return Some(dt);
    }
    let current_year = chrono::Local::now().format("%Y").to_string();
    if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(&format!("{} {}", current_year, t), "%Y %b %e %H:%M:%S") {
        return Some(dt);
    }
    if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(&format!("{} {}", current_year, t), "%Y %b %d %H:%M:%S") {
        return Some(dt);
    }
    None
}

pub fn extract_and_parse_date(line: &str) -> Option<chrono::NaiveDateTime> {
    if let Some(pos) = find_timestamp_iso(line) {
        return parse_any_date(&line[pos..pos+19]);
    }
    if let Some(pos) = find_timestamp_clf(line) {
        return parse_any_date(&line[pos..pos+20]);
    }
    if let Some(pos) = find_timestamp_syslog(line) {
        return parse_any_date(&line[pos..pos+15]);
    }
    None
}
