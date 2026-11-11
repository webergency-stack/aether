use crate::client::DaemonClient;
use webergency_stack_core::cli::tui::{KeyEvent, MouseEvent, TextEditor as CoreTextEditor};

pub struct TextEditor {
    pub inner: CoreTextEditor,
}

impl std::ops::Deref for TextEditor {
    type Target = CoreTextEditor;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for TextEditor {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl TextEditor {
    pub fn new(
        file_path: String,
        content: String,
        file_type: String,
        is_pod_config: bool,
        pod_id: Option<String>,
    ) -> Self {
        let mut inner = CoreTextEditor::new(file_path, content, file_type);
        inner.is_pod_config = is_pod_config;
        inner.pod_id = pod_id;

        Self { inner }
    }

    fn save_with_client(ed: &mut CoreTextEditor, client: &DaemonClient) -> bool {
        ed.validate();
        if let Some(ref err) = ed.error_message {
            ed.set_status(format!("Error: Cannot save invalid syntax! {}", err));
            return false;
        }
        let full_text = ed.content();
        let res = if ed.file_type == "env" {
            if let Some(ref id) = ed.pod_id {
                client.save_instance_env_raw(id, &full_text)
            } else {
                Err("Missing Instance ID".to_string())
            }
        } else if ed.is_pod_config {
            if let Some(ref id) = ed.pod_id {
                client.save_instance_config_raw(id, &full_text)
            } else {
                Err("Missing Instance ID".to_string())
            }
        } else {
            client.save_daemon_config_raw(&full_text)
        };
        match res {
            Ok(true) => {
                ed.is_dirty = false;
                ed.original_content = full_text;
                ed.set_status("File saved successfully.".to_string());
                true
            }
            Ok(false) => {
                ed.set_status("Error: Failed to save file.".to_string());
                false
            }
            Err(e) => {
                ed.set_status(format!("Error saving file: {}", e));
                false
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent, client: &DaemonClient) -> bool {
        self.inner
            .handle_key_event(key, |ed| Self::save_with_client(ed, client))
    }

    pub fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        width: usize,
        height: usize,
        client: &DaemonClient,
    ) -> bool {
        self.inner.handle_mouse_event(mouse, width, height, |ed| {
            Self::save_with_client(ed, client)
        })
    }

    pub fn render(&mut self, width: usize, height: usize) -> String {
        self.inner.render(width, height)
    }
}
