use crate::terminal::utils::StringExt;
use webergency_stack_core::tui::KeyCode;

#[derive(Debug, Clone)]
pub struct InputField
{
    pub value: String,
    pub cursor: usize,
}

impl InputField
{
    pub fn new( value: String ) -> Self
    {
        let len = value.chars().count();
        Self { value, cursor: len }
    }

    pub fn insert_char( &mut self, c: char )
    {
        let chars: Vec<char> = self.value.chars().collect();
        if self.cursor <= chars.len()
        {
            let mut new_chars = chars;
            new_chars.insert( self.cursor, c );
            self.value = new_chars.into_iter().collect();
            self.cursor += 1;
        }
    }

    pub fn delete_backspace( &mut self )
    {
        if self.cursor > 0
        {
            let mut chars: Vec<char> = self.value.chars().collect();
            if self.cursor <= chars.len()
            {
                chars.remove( self.cursor - 1 );
                self.value = chars.into_iter().collect();
                self.cursor -= 1;
            }
        }
    }

    pub fn move_left( &mut self )
    {
        if self.cursor > 0
        {
            self.cursor -= 1;
        }
    }

    pub fn move_right( &mut self )
    {
        let len = self.value.chars().count();
        if self.cursor < len
        {
            self.cursor += 1;
        }
    }

    pub fn move_home( &mut self )
    {
        self.cursor = 0;
    }

    pub fn move_end( &mut self )
    {
        self.cursor = self.value.chars().count();
    }

    pub fn set_cursor_from_click( &mut self, width: usize, click_x: usize, start_x: usize )
    {
        let chars: Vec<char> = self.value.chars().collect();
        let total_chars = chars.len();
        let visible_width = width.saturating_sub( 2 );
        
        let offset = if self.cursor >= visible_width
        {
            self.cursor - visible_width + 1
        }
        else
        {
            0
        };

        let text_start_x = start_x + 1;
        if click_x >= text_start_x && click_x < text_start_x + visible_width
        {
            let relative_idx = click_x - text_start_x;
            self.cursor = (offset + relative_idx).min( total_chars );
        }
    }

    pub fn render( &self, width: usize, active: bool ) -> String
    {
        let chars: Vec<char> = self.value.chars().collect();
        let total_chars = chars.len();
        
        let visible_width = width.saturating_sub( 2 );
        
        let offset = if self.cursor >= visible_width
        {
            self.cursor - visible_width + 1
        }
        else
        {
            0
        };

        let mut rendered = String::new();
        let bg_color = "\x1b[48;5;236m"; // Dark gray background
        let text_color = if active { "\x1b[36m" } else { "\x1b[37m" }; // Teal if active, white/default otherwise
        let reset = "\x1b[0m";
        let cursor_style = "\x1b[1;30;47m"; // White background, black text

        rendered.push_str( bg_color );
        rendered.push_str( text_color );

        // 1. Render left padding
        if offset > 0
        {
            let arrow_color = "\x1b[1;33m"; // Bold yellow for arrows
            rendered.push_str( &format!( "{}«{}", arrow_color, text_color ) );
        }
        else
        {
            rendered.push( ' ' );
        }

        // 2. Render content
        for i in 0..visible_width
        {
            let char_idx = offset + i;
            if char_idx == self.cursor && active
            {
                let c = if char_idx < total_chars { chars[char_idx] } else { ' ' };
                rendered.push_str( &format!( "{}{}{}{}", cursor_style, c, reset, bg_color ) );
                rendered.push_str( text_color );
            }
            else
            {
                if char_idx < total_chars
                {
                    rendered.push( chars[char_idx] );
                }
                else
                {
                    rendered.push( ' ' );
                }
            }
        }

        // 3. Render right padding
        if offset + visible_width < total_chars
        {
            let arrow_color = "\x1b[1;33m"; // Bold yellow for arrows
            rendered.push_str( &format!( "{}»{}", arrow_color, text_color ) );
        }
        else
        {
            rendered.push( ' ' );
        }

        rendered.push_str( reset );
        rendered
    }
}

#[derive(Debug, Clone)]
pub struct SelectField
{
    pub options: Vec<String>,
    pub selected_idx: usize,
    pub active_idx: usize,
    pub is_open: bool,
}

impl SelectField
{
    pub fn handle_open_key(&mut self, code: KeyCode) -> bool {
        if !self.is_open {
            return false;
        }
        match code {
            KeyCode::Esc => {
                self.is_open = false;
                true
            }
            KeyCode::Up => {
                if self.active_idx > 0 {
                    self.active_idx -= 1;
                }
                true
            }
            KeyCode::Down => {
                if self.active_idx + 1 < self.options.len() {
                    self.active_idx += 1;
                }
                true
            }
            KeyCode::Enter => {
                self.selected_idx = self.active_idx;
                self.is_open = false;
                true
            }
            _ => false,
        }
    }

    pub fn new( options: Vec<String>, initial: String ) -> Self
    {
        let selected_idx = options.iter().position( |o| o == &initial ).unwrap_or( 0 );
        Self {
            options,
            selected_idx,
            active_idx: selected_idx,
            is_open: false,
        }
    }

    pub fn value( &self ) -> String
    {
        if self.selected_idx < self.options.len()
        {
            self.options[self.selected_idx].clone()
        }
        else
        {
            String::new()
        }
    }

    pub fn render( &self, width: usize, active: bool ) -> String
    {
        let val = self.value();
        let visible_width = width.saturating_sub( 4 );
        
        let bg_color = "\x1b[48;5;236m"; // Dark gray background
        let text_color = if active { "\x1b[36m" } else { "\x1b[37m" };
        let reset = "\x1b[0m";

        let mut rendered = String::new();
        rendered.push_str( bg_color );
        rendered.push_str( text_color );

        // 1 space left padding
        rendered.push( ' ' );

        // Content
        let truncated = val.chars().take( visible_width ).collect::<String>().pad_end( visible_width );
        rendered.push_str( &truncated );

        // Right arrow and padding
        rendered.push_str( " ▼ " );
        rendered.push_str( reset );
        rendered
    }

    pub fn render_option( &self, idx: usize, width: usize ) -> String
    {
        let opt = &self.options[idx];
        let is_active = idx == self.active_idx;
        let bg_color = "\x1b[48;5;236m";
        let reset = "\x1b[0m";
        
        let content_width = width.saturating_sub( 1 );
        let opt_truncated = opt.chars().take( content_width ).collect::<String>().pad_end( content_width );

        let content = if is_active
        {
            format!( "·{}", opt_truncated )
        }
        else
        {
            format!( " {}", opt_truncated )
        };

        let text_style = if is_active { "\x1b[1;36m" } else { "\x1b[37m" };
        format!( "{}{}{}{}", bg_color, text_style, content, reset )
    }
}
