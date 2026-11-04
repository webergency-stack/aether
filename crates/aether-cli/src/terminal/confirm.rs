use webergency_stack_core::tui::KeyCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmResult
{
    None,
    Yes,
    Dismiss,
}

pub fn handle_confirm_key(
    key_code: KeyCode,
    yes_selected: &mut bool,
) -> ConfirmResult
{
    match key_code
    {
        KeyCode::Left | KeyCode::Right | KeyCode::Char( 'h' ) | KeyCode::Char( 'l' ) => {
            *yes_selected = !*yes_selected;
            ConfirmResult::None
        }
        KeyCode::Char( 'y' ) | KeyCode::Char( 'Y' ) => {
            ConfirmResult::Yes
        }
        KeyCode::Char( 'n' ) | KeyCode::Char( 'N' ) | KeyCode::Esc => {
            ConfirmResult::Dismiss
        }
        KeyCode::Enter => {
            if *yes_selected
            {
                ConfirmResult::Yes
            }
            else
            {
                ConfirmResult::Dismiss
            }
        }
        _ => ConfirmResult::None
    }
}
