use super::fields::{InputField, SelectField};
use webergency_stack_core::tui::{KeyEvent, KeyCode, KeyModifiers};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SettingsFormField
{
    Runtime,
    ApiBind,
    InstancesPath,
    CpuLimit,
    MemoryLimit,
    Submit,
    Cancel,
}

#[derive(Debug, Clone)]
pub struct SettingsForm
{
    pub runtime: SelectField,
    pub api_bind: InputField,
    pub instances_path: InputField,
    pub cpu_limit: InputField,
    pub memory_limit: InputField,
    pub active_field: SettingsFormField,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RegistryFormField
{
    Name,
    Url,
    Token,
    Submit,
    Cancel,
}

#[derive(Debug, Clone)]
pub struct RegistryForm
{
    pub name: InputField,
    pub url: InputField,
    pub token: InputField,
    pub active_field: RegistryFormField,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OrganizationFormField
{
    Scope,
    RegistryName,
    Submit,
    Cancel,
}

#[derive(Debug, Clone)]
pub struct OrganizationForm
{
    pub scope: InputField,
    pub registry_name: SelectField,
    pub active_field: OrganizationFormField,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CreateInstanceFormField
{
    Package,
    Version,
    InstanceName,
    Submit,
    Cancel,
}

#[derive(Debug, Clone)]
pub struct CreateInstanceForm
{
    pub package: InputField,
    pub version: SelectField,
    pub instance_name: InputField,
    pub active_field: CreateInstanceFormField,
    pub last_fetched_package: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UpdateInstanceFormField
{
    Version,
    Submit,
    Cancel,
}

#[derive(Debug, Clone)]
pub struct UpdateInstanceForm
{
    pub version: SelectField,
    pub active_field: UpdateInstanceFormField,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FormKeyResult<T>
{
    Consumed,
    Submit( T ),
    Cancel,
}

pub enum FormField<'a> {
    Input(&'a mut InputField),
    Select(&'a mut SelectField),
    Submit,
    Cancel,
}

pub trait Form: Clone {
    fn field_count(&self) -> usize;
    fn active_index(&self) -> usize;
    fn set_active_index(&mut self, index: usize);
    fn field_at_mut(&mut self, index: usize) -> FormField<'_>;
    fn open_dropdown(&self) -> Option<(&SelectField, usize, usize)> { None }
}

#[derive(Debug, Clone)]
pub enum ActiveForm {
    Settings(SettingsForm),
    Registry(RegistryForm),
    Org(OrganizationForm),
    CreateInstance(CreateInstanceForm),
    UpdateInstance(UpdateInstanceForm),
    PortVariables(PortVariablesForm),
}

impl ActiveForm {
    pub fn handle_key(&mut self, key: KeyEvent) -> FormKeyResult<ActiveForm> {
        match self {
            ActiveForm::Settings(f) => match handle_key_form_generic(f, key) {
                FormKeyResult::Consumed => FormKeyResult::Consumed,
                FormKeyResult::Submit(updated) => FormKeyResult::Submit(ActiveForm::Settings(updated)),
                FormKeyResult::Cancel => FormKeyResult::Cancel,
            },
            ActiveForm::Registry(f) => match handle_key_form_generic(f, key) {
                FormKeyResult::Consumed => FormKeyResult::Consumed,
                FormKeyResult::Submit(updated) => FormKeyResult::Submit(ActiveForm::Registry(updated)),
                FormKeyResult::Cancel => FormKeyResult::Cancel,
            },
            ActiveForm::Org(f) => match handle_key_form_generic(f, key) {
                FormKeyResult::Consumed => FormKeyResult::Consumed,
                FormKeyResult::Submit(updated) => FormKeyResult::Submit(ActiveForm::Org(updated)),
                FormKeyResult::Cancel => FormKeyResult::Cancel,
            },
            ActiveForm::CreateInstance(f) => match handle_key_form_generic(f, key) {
                FormKeyResult::Consumed => FormKeyResult::Consumed,
                FormKeyResult::Submit(updated) => FormKeyResult::Submit(ActiveForm::CreateInstance(updated)),
                FormKeyResult::Cancel => FormKeyResult::Cancel,
            },
            ActiveForm::UpdateInstance(f) => match handle_key_form_generic(f, key) {
                FormKeyResult::Consumed => FormKeyResult::Consumed,
                FormKeyResult::Submit(updated) => FormKeyResult::Submit(ActiveForm::UpdateInstance(updated)),
                FormKeyResult::Cancel => FormKeyResult::Cancel,
            },
            ActiveForm::PortVariables(f) => match handle_key_form_generic(f, key) {
                FormKeyResult::Consumed => FormKeyResult::Consumed,
                FormKeyResult::Submit(updated) => FormKeyResult::Submit(ActiveForm::PortVariables(updated)),
                FormKeyResult::Cancel => FormKeyResult::Cancel,
            },
        }
    }
}

impl Form for ActiveForm {
    fn field_count(&self) -> usize {
        match self {
            ActiveForm::Settings(f) => f.field_count(),
            ActiveForm::Registry(f) => f.field_count(),
            ActiveForm::Org(f) => f.field_count(),
            ActiveForm::CreateInstance(f) => f.field_count(),
            ActiveForm::UpdateInstance(f) => f.field_count(),
            ActiveForm::PortVariables(f) => f.field_count(),
        }
    }
    fn active_index(&self) -> usize {
        match self {
            ActiveForm::Settings(f) => f.active_index(),
            ActiveForm::Registry(f) => f.active_index(),
            ActiveForm::Org(f) => f.active_index(),
            ActiveForm::CreateInstance(f) => f.active_index(),
            ActiveForm::UpdateInstance(f) => f.active_index(),
            ActiveForm::PortVariables(f) => f.active_index(),
        }
    }
    fn set_active_index(&mut self, index: usize) {
        match self {
            ActiveForm::Settings(f) => f.set_active_index(index),
            ActiveForm::Registry(f) => f.set_active_index(index),
            ActiveForm::Org(f) => f.set_active_index(index),
            ActiveForm::CreateInstance(f) => f.set_active_index(index),
            ActiveForm::UpdateInstance(f) => f.set_active_index(index),
            ActiveForm::PortVariables(f) => f.set_active_index(index),
        }
    }
    fn field_at_mut(&mut self, index: usize) -> FormField<'_> {
        match self {
            ActiveForm::Settings(f) => f.field_at_mut(index),
            ActiveForm::Registry(f) => f.field_at_mut(index),
            ActiveForm::Org(f) => f.field_at_mut(index),
            ActiveForm::CreateInstance(f) => f.field_at_mut(index),
            ActiveForm::UpdateInstance(f) => f.field_at_mut(index),
            ActiveForm::PortVariables(f) => f.field_at_mut(index),
        }
    }
    fn open_dropdown(&self) -> Option<(&SelectField, usize, usize)> {
        match self {
            ActiveForm::Settings(f) => f.open_dropdown(),
            ActiveForm::Registry(f) => f.open_dropdown(),
            ActiveForm::Org(f) => f.open_dropdown(),
            ActiveForm::CreateInstance(f) => f.open_dropdown(),
            ActiveForm::UpdateInstance(f) => f.open_dropdown(),
            ActiveForm::PortVariables(f) => f.open_dropdown(),
        }
    }
}


pub fn handle_key_form_generic<F: Form>(form: &mut F, key: KeyEvent) -> FormKeyResult<F>
where
    F: Clone,
{
    let count = form.field_count();
    for i in 0..count {
        if let FormField::Select(ref mut select) = form.field_at_mut(i) {
            if select.is_open {
                select.handle_open_key(key.code);
                return FormKeyResult::Consumed;
            }
        }
    }

    match key.code {
        KeyCode::Esc => {
            return FormKeyResult::Cancel;
        }
        KeyCode::Tab | KeyCode::Down => {
            let next_idx = (form.active_index() + 1) % count;
            form.set_active_index(next_idx);
        }
        KeyCode::Up => {
            let prev_idx = (form.active_index() + count - 1) % count;
            form.set_active_index(prev_idx);
        }
        KeyCode::Left => {
            let active = form.active_index();
            match form.field_at_mut(active) {
                FormField::Input(input) => {
                    input.move_left();
                }
                FormField::Submit | FormField::Cancel => {
                    form.set_active_index(count - 2);
                }
                _ => {}
            }
        }
        KeyCode::Right => {
            let active = form.active_index();
            match form.field_at_mut(active) {
                FormField::Input(input) => {
                    input.move_right();
                }
                FormField::Submit | FormField::Cancel => {
                    form.set_active_index(count - 1);
                }
                _ => {}
            }
        }
        KeyCode::Enter => {
            let active = form.active_index();
            match form.field_at_mut(active) {
                FormField::Select(select) => {
                    if !select.options.is_empty() {
                        select.active_idx = select.selected_idx;
                        select.is_open = true;
                    }
                }
                FormField::Cancel => {
                    return FormKeyResult::Cancel;
                }
                _ => {
                    return FormKeyResult::Submit(form.clone());
                }
            }
        }
        KeyCode::Backspace => {
            let active = form.active_index();
            if let FormField::Input(input) = form.field_at_mut(active) {
                input.delete_backspace();
            }
        }
        KeyCode::Char(c) => {
            let active = form.active_index();
            if key.modifiers.contains(KeyModifiers::CONTROL) {
                if c == 'a' || c == 'A' {
                    if let FormField::Input(input) = form.field_at_mut(active) {
                        input.move_home();
                    }
                } else if c == 'e' || c == 'E' {
                    if let FormField::Input(input) = form.field_at_mut(active) {
                        input.move_end();
                    }
                }
            } else {
                if let FormField::Input(input) = form.field_at_mut(active) {
                    input.insert_char(c);
                }
            }
        }
        _ => {}
    }

    FormKeyResult::Consumed
}

pub fn handle_click_field_generic<F: Form>(form: &mut F, idx: usize, click_x: usize, start_x: usize) {
    if form.active_index() == idx {
        if let FormField::Input(input) = form.field_at_mut(idx) {
            input.set_cursor_from_click(39, click_x, start_x);
        }
    } else {
        form.set_active_index(idx);
        if let FormField::Select(select) = form.field_at_mut(idx) {
            if !select.options.is_empty() {
                select.active_idx = select.selected_idx;
                select.is_open = true;
            }
        }
    }
}

impl SettingsFormField {
    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => SettingsFormField::Runtime,
            1 => SettingsFormField::ApiBind,
            2 => SettingsFormField::InstancesPath,
            3 => SettingsFormField::CpuLimit,
            4 => SettingsFormField::MemoryLimit,
            5 => SettingsFormField::Submit,
            6 => SettingsFormField::Cancel,
            _ => SettingsFormField::Runtime,
        }
    }
    pub fn to_index(&self) -> usize {
        match self {
            SettingsFormField::Runtime => 0,
            SettingsFormField::ApiBind => 1,
            SettingsFormField::InstancesPath => 2,
            SettingsFormField::CpuLimit => 3,
            SettingsFormField::MemoryLimit => 4,
            SettingsFormField::Submit => 5,
            SettingsFormField::Cancel => 6,
        }
    }
}

impl Form for SettingsForm {
    fn field_count(&self) -> usize { 7 }
    fn active_index(&self) -> usize { self.active_field.to_index() }
    fn set_active_index(&mut self, index: usize) { self.active_field = SettingsFormField::from_index(index); }
    fn field_at_mut(&mut self, index: usize) -> FormField<'_> {
        match index {
            0 => FormField::Select(&mut self.runtime),
            1 => FormField::Input(&mut self.api_bind),
            2 => FormField::Input(&mut self.instances_path),
            3 => FormField::Input(&mut self.cpu_limit),
            4 => FormField::Input(&mut self.memory_limit),
            5 => FormField::Submit,
            6 => FormField::Cancel,
            _ => panic!("Index out of bounds"),
        }
    }
    fn open_dropdown(&self) -> Option<(&SelectField, usize, usize)> {
        if self.runtime.is_open {
            Some((&self.runtime, 28, 5))
        } else {
            None
        }
    }
}

impl RegistryFormField {
    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => RegistryFormField::Name,
            1 => RegistryFormField::Url,
            2 => RegistryFormField::Token,
            3 => RegistryFormField::Submit,
            4 => RegistryFormField::Cancel,
            _ => RegistryFormField::Name,
        }
    }
    pub fn to_index(&self) -> usize {
        match self {
            RegistryFormField::Name => 0,
            RegistryFormField::Url => 1,
            RegistryFormField::Token => 2,
            RegistryFormField::Submit => 3,
            RegistryFormField::Cancel => 4,
        }
    }
}

impl Form for RegistryForm {
    fn field_count(&self) -> usize { 5 }
    fn active_index(&self) -> usize { self.active_field.to_index() }
    fn set_active_index(&mut self, index: usize) { self.active_field = RegistryFormField::from_index(index); }
    fn field_at_mut(&mut self, index: usize) -> FormField<'_> {
        match index {
            0 => FormField::Input(&mut self.name),
            1 => FormField::Input(&mut self.url),
            2 => FormField::Input(&mut self.token),
            3 => FormField::Submit,
            4 => FormField::Cancel,
            _ => panic!("Index out of bounds"),
        }
    }
}

impl OrganizationFormField {
    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => OrganizationFormField::Scope,
            1 => OrganizationFormField::RegistryName,
            2 => OrganizationFormField::Submit,
            3 => OrganizationFormField::Cancel,
            _ => OrganizationFormField::Scope,
        }
    }
    pub fn to_index(&self) -> usize {
        match self {
            OrganizationFormField::Scope => 0,
            OrganizationFormField::RegistryName => 1,
            OrganizationFormField::Submit => 2,
            OrganizationFormField::Cancel => 3,
        }
    }
}

impl Form for OrganizationForm {
    fn field_count(&self) -> usize { 4 }
    fn active_index(&self) -> usize { self.active_field.to_index() }
    fn set_active_index(&mut self, index: usize) { self.active_field = OrganizationFormField::from_index(index); }
    fn field_at_mut(&mut self, index: usize) -> FormField<'_> {
        match index {
            0 => FormField::Input(&mut self.scope),
            1 => FormField::Select(&mut self.registry_name),
            2 => FormField::Submit,
            3 => FormField::Cancel,
            _ => panic!("Index out of bounds"),
        }
    }
    fn open_dropdown(&self) -> Option<(&SelectField, usize, usize)> {
        if self.registry_name.is_open {
            Some((&self.registry_name, 23, 7))
        } else {
            None
        }
    }
}

impl CreateInstanceFormField {
    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => CreateInstanceFormField::Package,
            1 => CreateInstanceFormField::Version,
            2 => CreateInstanceFormField::InstanceName,
            3 => CreateInstanceFormField::Submit,
            4 => CreateInstanceFormField::Cancel,
            _ => CreateInstanceFormField::Package,
        }
    }
    pub fn to_index(&self) -> usize {
        match self {
            CreateInstanceFormField::Package => 0,
            CreateInstanceFormField::Version => 1,
            CreateInstanceFormField::InstanceName => 2,
            CreateInstanceFormField::Submit => 3,
            CreateInstanceFormField::Cancel => 4,
        }
    }
}

impl Form for CreateInstanceForm {
    fn field_count(&self) -> usize { 5 }
    fn active_index(&self) -> usize { self.active_field.to_index() }
    fn set_active_index(&mut self, index: usize) { self.active_field = CreateInstanceFormField::from_index(index); }
    fn field_at_mut(&mut self, index: usize) -> FormField<'_> {
        match index {
            0 => FormField::Input(&mut self.package),
            1 => FormField::Select(&mut self.version),
            2 => FormField::Input(&mut self.instance_name),
            3 => FormField::Submit,
            4 => FormField::Cancel,
            _ => panic!("Index out of bounds"),
        }
    }
    fn open_dropdown(&self) -> Option<(&SelectField, usize, usize)> {
        if self.version.is_open {
            Some((&self.version, 23, 7))
        } else {
            None
        }
    }
}

impl UpdateInstanceFormField {
    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => UpdateInstanceFormField::Version,
            1 => UpdateInstanceFormField::Submit,
            2 => UpdateInstanceFormField::Cancel,
            _ => UpdateInstanceFormField::Version,
        }
    }
    pub fn to_index(&self) -> usize {
        match self {
            UpdateInstanceFormField::Version => 0,
            UpdateInstanceFormField::Submit => 1,
            UpdateInstanceFormField::Cancel => 2,
        }
    }
}

impl Form for UpdateInstanceForm {
    fn field_count(&self) -> usize { 3 }
    fn active_index(&self) -> usize { self.active_field.to_index() }
    fn set_active_index(&mut self, index: usize) { self.active_field = UpdateInstanceFormField::from_index(index); }
    fn field_at_mut(&mut self, index: usize) -> FormField<'_> {
        match index {
            0 => FormField::Select(&mut self.version),
            1 => FormField::Submit,
            2 => FormField::Cancel,
            _ => panic!("Index out of bounds"),
        }
    }
    fn open_dropdown(&self) -> Option<(&SelectField, usize, usize)> {
        if self.version.is_open {
            Some((&self.version, 23, 7))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PortVariableField {
    pub label: String,
    pub original_key: String,
    pub original_val: String,
    pub field: InputField,
}

#[derive(Debug, Clone)]
pub struct PortVariablesForm {
    pub instance_id: String,
    pub variables: Vec<PortVariableField>,
    pub active_index: usize,
    pub raw_config_json: String,
}

impl Form for PortVariablesForm {
    fn field_count(&self) -> usize { self.variables.len() + 2 }
    fn active_index(&self) -> usize { self.active_index }
    fn set_active_index(&mut self, index: usize) { self.active_index = index; }
    fn field_at_mut(&mut self, index: usize) -> FormField<'_> {
        let vars_len = self.variables.len();
        if index < vars_len {
            FormField::Input(&mut self.variables[index].field)
        } else if index == vars_len {
            FormField::Submit
        } else if index == vars_len + 1 {
            FormField::Cancel
        } else {
            panic!("Index out of bounds")
        }
    }
}
