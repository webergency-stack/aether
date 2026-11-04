use super::utils::{strip_ansi, StringExt};

#[derive(Clone, PartialEq)]
pub enum DialogRow
{
    Empty,
    Text( String, Alignment ),
    Buttons { yes_selected: bool },
    FormButtons { submit_selected: bool, cancel_selected: bool },
}

#[derive(Clone, Copy, PartialEq)]
pub enum Alignment
{
    Left,
    Center,
}

pub fn get_dialog_width(rows: &[DialogRow], min_width: usize) -> usize {
    let mut max_len = 0;
    for row in rows {
        if let DialogRow::Text(text, alignment) = row {
            let vis_len = strip_ansi(text).chars().count();
            let row_width = match alignment {
                Alignment::Center => vis_len,
                Alignment::Left => vis_len + 6,
            };
            if row_width > max_len {
                max_len = row_width;
            }
        }
    }
    (max_len + 2).max(min_width)
}

pub fn draw_dialog(
    width: usize,
    rows: &[DialogRow],
) -> ( usize, usize, Vec<String> )
{
    let dialog_width = width;
    let dialog_height = rows.len() + 2;
    let inner_width = dialog_width.saturating_sub( 2 );
    let reset = "\x1b[0m";
    let border_color = "\x1b[1;37m"; // White border color

    let mut lines = Vec::new();

    lines.push( format!( "{}╔{}╗{}", border_color, "═".repeat( inner_width ), reset ) );

    for row in rows
    {
        let formatted_line = match row
        {
            DialogRow::Empty => {
                " ".repeat( inner_width )
            }
            DialogRow::Text( text, alignment ) => {
                let stripped = strip_ansi( text );
                let text_visible_len = stripped.chars().count();
                match alignment
                {
                    Alignment::Center => {
                        let padding = inner_width.saturating_sub( text_visible_len ) / 2;
                        let right_padding = inner_width.saturating_sub( text_visible_len ).saturating_sub( padding );
                        format!( "{}{}{}", " ".repeat( padding ), text, " ".repeat( right_padding ) )
                    }
                    Alignment::Left => {
                        let content_width = inner_width.saturating_sub( 6 );
                        let padded_content = text.pad_end( content_width );
                        format!( "   {}   ", padded_content )
                    }
                }
            }
            DialogRow::Buttons { yes_selected } => {
                let yes_str = if *yes_selected
                {
                    "\x1b[1m\x1b[30m\x1b[46m  YES  \x1b[0m"
                }
                else
                {
                    "\x1b[90m  YES  \x1b[0m"
                };

                let no_str = if !*yes_selected
                {
                    "\x1b[1m\x1b[30m\x1b[46m  NO   \x1b[0m"
                }
                else
                {
                    "\x1b[90m  NO   \x1b[0m"
                };

                let btn_block_width = 24;
                let left_padding = inner_width.saturating_sub( btn_block_width ) / 2;
                let right_padding = inner_width.saturating_sub( btn_block_width ).saturating_sub( left_padding );
                format!( "{}{}{}{}{}", " ".repeat( left_padding ), yes_str, " ".repeat( 10 ), no_str, " ".repeat( right_padding ) )
            }
            DialogRow::FormButtons { submit_selected, cancel_selected } => {
                let submit_str = if *submit_selected
                {
                    "\x1b[1m\x1b[30m\x1b[46m  SUBMIT  \x1b[0m"
                }
                else
                {
                    "\x1b[1m\x1b[37m\x1b[100m  SUBMIT  \x1b[0m"
                };

                let cancel_str = if *cancel_selected
                {
                    "\x1b[1m\x1b[30m\x1b[46m  CANCEL  \x1b[0m"
                }
                else
                {
                    "\x1b[1m\x1b[37m\x1b[100m  CANCEL  \x1b[0m"
                };

                let btn_block_width = 30; // 10 + 10 + 10 = 30
                let left_padding = inner_width.saturating_sub( btn_block_width ) / 2;
                let right_padding = inner_width.saturating_sub( btn_block_width ).saturating_sub( left_padding );
                format!( "{}{}{}{}{}", " ".repeat( left_padding ), submit_str, " ".repeat( 10 ), cancel_str, " ".repeat( right_padding ) )
            }
        };

        lines.push( format!( "{}║{}║{}", border_color, formatted_line, reset ) );
    }

    lines.push( format!( "{}╚{}╝{}", border_color, "═".repeat( inner_width ), reset ) );

    ( dialog_width, dialog_height, lines )
}

pub fn draw_confirm_dialog(
    start_x: usize,
    start_y: usize,
    dialog_width: usize,
    title: &str,
    target_name: &str,
    prompt: &str,
    yes_selected: bool,
    yes_action: super::ClickAction,
    no_action: super::ClickAction,
    regions: &mut Vec<super::TouchRegion>,
) -> ( usize, usize, Vec<String> )
{
    let rows = vec![
        DialogRow::Empty,
        DialogRow::Empty,
        DialogRow::Text( title.to_string(), Alignment::Center ),
        DialogRow::Text( target_name.to_string(), Alignment::Center ),
        DialogRow::Text( prompt.to_string(), Alignment::Center ),
        DialogRow::Empty,
        DialogRow::Buttons { yes_selected },
        DialogRow::Empty,
        DialogRow::Empty,
    ];

    let inner_width = dialog_width.saturating_sub( 2 );
    let left_padding = inner_width.saturating_sub( 24 ) / 2;
    regions.push( super::TouchRegion {
        bounds_x: ( start_x + 1 + left_padding )..( start_x + 1 + left_padding + 7 ),
        bounds_y: ( start_y + 7 )..( start_y + 8 ),
        z_index: 1,
        action: yes_action,
    });
    regions.push( super::TouchRegion {
        bounds_x: ( start_x + 1 + left_padding + 17 )..( start_x + 1 + left_padding + 24 ),
        bounds_y: ( start_y + 7 )..( start_y + 8 ),
        z_index: 1,
        action: no_action,
    });

    draw_dialog( dialog_width, &rows )
}
