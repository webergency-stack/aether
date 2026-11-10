use crate::terminal::{ClickAction, TerminalManager};
use std::rc::Rc;
pub use webergency_stack_core::cli::tui::{
    FormFieldRef as FormField, FormKeyResult, FormModalItem, FormModalSpec, FormModel, InputField,
    KeyCode, KeyEvent, KeyModifiers, SelectField,
};

macro_rules! impl_form_field_enum
{
    ( $enum_name:ident, $default_variant:ident, $( $idx:literal => $variant:ident ),+ $(,)? ) =>
    {
        impl $enum_name
        {
            pub fn from_index( idx: usize ) -> Self
            {
                match idx
                {
                    $( $idx => Self::$variant, )+
                    _ => Self::$default_variant,
                }
            }

            pub fn to_index( self ) -> usize
            {
                match self
                {
                    $( Self::$variant => $idx, )+
                }
            }
        }
    };
}

fn build_modal_spec(
    min_width: usize,
    title: &str,
    items: Vec<FormModalItem>,
    extra_empty_before_buttons: bool,
    submit_selected: bool,
    cancel_selected: bool,
) -> FormModalSpec<ClickAction>
{
    FormModalSpec {
        min_width,
        title: title.to_string(),
        items,
        extra_empty_before_buttons,
        submit_selected,
        cancel_selected,
        on_field_click: Rc::new( ClickAction::ClickFormField ),
        on_dropdown_select: Rc::new( ClickAction::SelectDropdownOption ),
        on_submit: ClickAction::FormSubmitActive,
        on_cancel: ClickAction::FormCancelActive,
    }
}

fn validate_required( value: &str, message: &str ) -> Option<String>
{
    if( value.trim().is_empty() )
    {
        Some( message.to_string() )
    }
    else
    {
        None
    }
}

fn validate_optional_uint<T: std::str::FromStr>( value: &str, message: &str ) -> Option<String>
{
    let trimmed = value.trim();
    if( !trimmed.is_empty() && trimmed.parse::<T>().is_err() )
    {
        Some( message.to_string() )
    }
    else
    {
        None
    }
}

fn validate_http_url( value: &str, required_msg: &str ) -> Option<String>
{
    let trimmed = value.trim();
    if( trimmed.is_empty() || trimmed == "http://" || trimmed == "https://" )
    {
        Some( required_msg.to_string() )
    }
    else if( !trimmed.starts_with( "http://" ) && !trimmed.starts_with( "https://" ) )
    {
        Some( "URL must start with http:// or https://".to_string() )
    }
    else
    {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl_form_field_enum!(
    SettingsFormField,
    Runtime,
    0 => Runtime,
    1 => ApiBind,
    2 => InstancesPath,
    3 => CpuLimit,
    4 => MemoryLimit,
    5 => Submit,
    6 => Cancel,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsForm
{
    pub runtime: SelectField,
    pub api_bind: InputField,
    pub instances_path: InputField,
    pub cpu_limit: InputField,
    pub memory_limit: InputField,
    pub active_field: SettingsFormField,
    pub errors: [Option<String>; 5],
}

impl SettingsForm
{
    pub fn new(
        runtime: SelectField,
        api_bind: InputField,
        instances_path: InputField,
        cpu_limit: InputField,
        memory_limit: InputField,
    ) -> Self
    {
        Self {
            runtime,
            api_bind,
            instances_path,
            cpu_limit,
            memory_limit,
            active_field: SettingsFormField::Runtime,
            errors: [None, None, None, None, None],
        }
    }

    pub fn validate( &mut self ) -> bool
    {
        self.errors = [
            validate_required( &self.runtime.value(), "Container runtime is required" ),
            validate_required( &self.api_bind.value, "API Bind address is required" ),
            validate_required( &self.instances_path.value, "Instances path is required" ),
            validate_optional_uint::<u32>(
                &self.cpu_limit.value,
                "CPU Limit must be an integer percentage",
            ),
            validate_optional_uint::<u64>(
                &self.memory_limit.value,
                "Memory Limit must be an integer (MB)",
            ),
        ];

        self.errors.iter().all( Option::is_none )
    }

    pub fn clear_error_at( &mut self, index: usize )
    {
        if( index < self.errors.len() )
        {
            self.errors[index] = None;
        }
    }

    pub fn to_modal_spec( &self ) -> FormModalSpec<ClickAction>
    {
        let is_rt = self.active_field == SettingsFormField::Runtime;
        let is_bind = self.active_field == SettingsFormField::ApiBind;
        let is_path = self.active_field == SettingsFormField::InstancesPath;
        let is_cpu = self.active_field == SettingsFormField::CpuLimit;
        let is_mem = self.active_field == SettingsFormField::MemoryLimit;
        let is_submit = self.active_field == SettingsFormField::Submit;
        let is_cancel = self.active_field == SettingsFormField::Cancel;

        let items = vec![
            FormModalItem::select( 0, "  Container Runtime: ", &self.runtime, 38, is_rt, 8 )
                .with_error( self.errors[0].clone() ),
            FormModalItem::input( 1, "  API Bind Address:  ", &self.api_bind, 38, is_bind )
                .with_error( self.errors[1].clone() ),
            FormModalItem::input( 2, "  Instances Path:    ", &self.instances_path, 38, is_path )
                .with_error( self.errors[2].clone() ),
            FormModalItem::input( 3, "  Default CPU (%):   ", &self.cpu_limit, 38, is_cpu )
                .with_error( self.errors[3].clone() ),
            FormModalItem::input( 4, "  Default Mem (MB):  ", &self.memory_limit, 38, is_mem )
                .with_error( self.errors[4].clone() ),
        ];

        build_modal_spec( 66, " EDIT DAEMON SETTINGS ", items, true, is_submit, is_cancel )
    }
}

impl FormModel for SettingsForm
{
    fn field_count( &self ) -> usize { 7 }
    fn active_index( &self ) -> usize { self.active_field.to_index() }
    fn set_active_index( &mut self, index: usize )
    {
        self.active_field = SettingsFormField::from_index( index );
    }
    fn field_at_mut( &mut self, index: usize ) -> FormField<'_>
    {
        match index
        {
            0 => FormField::Select( &mut self.runtime ),
            1 => FormField::Input( &mut self.api_bind ),
            2 => FormField::Input( &mut self.instances_path ),
            3 => FormField::Input( &mut self.cpu_limit ),
            4 => FormField::Input( &mut self.memory_limit ),
            5 => FormField::Submit,
            6 => FormField::Cancel,
            _ => panic!( "Index out of bounds" ),
        }
    }
    fn open_dropdown( &mut self ) -> Option<&mut SelectField>
    {
        if( self.runtime.is_open ){ Some( &mut self.runtime ) } else { None }
    }
}

impl Form for SettingsForm
{
    fn validate_form( &mut self ) -> bool
    {
        self.validate()
    }

    fn clear_error_at( &mut self, index: usize )
    {
        SettingsForm::clear_error_at( self, index );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryFormField
{
    Name,
    Url,
    Token,
    Submit,
    Cancel,
}

impl_form_field_enum!(
    RegistryFormField,
    Name,
    0 => Name,
    1 => Url,
    2 => Token,
    3 => Submit,
    4 => Cancel,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryForm
{
    pub name: InputField,
    pub url: InputField,
    pub token: InputField,
    pub active_field: RegistryFormField,
    pub errors: [Option<String>; 3],
}

impl RegistryForm
{
    pub fn new( name: String, url: String, token: String ) -> Self
    {
        Self {
            name: InputField::new( name ),
            url: InputField::new( url ),
            token: InputField::new_masked( token ),
            active_field: RegistryFormField::Name,
            errors: [None, None, None],
        }
    }

    pub fn validate( &mut self ) -> bool
    {
        self.errors = [
            validate_required( &self.name.value, "Registry name is required" ),
            validate_http_url( &self.url.value, "Registry URL is required" ),
            validate_required( &self.token.value, "Auth token is required" ),
        ];

        self.errors.iter().all( Option::is_none )
    }

    pub fn clear_error_at( &mut self, index: usize )
    {
        if( index < self.errors.len() )
        {
            self.errors[index] = None;
        }
    }

    pub fn to_modal_spec( &self ) -> FormModalSpec<ClickAction>
    {
        let is_name = self.active_field == RegistryFormField::Name;
        let is_url = self.active_field == RegistryFormField::Url;
        let is_tok = self.active_field == RegistryFormField::Token;
        let is_submit = self.active_field == RegistryFormField::Submit;
        let is_cancel = self.active_field == RegistryFormField::Cancel;

        let masked_token = self.token.clone().with_masked( true );
        let items = vec![
            FormModalItem::input( 0, "  Registry Name: ", &self.name, 38, is_name )
                .with_error( self.errors[0].clone() ),
            FormModalItem::input( 1, "  Registry URL:  ", &self.url, 38, is_url )
                .with_error( self.errors[1].clone() ),
            FormModalItem::input( 2, "  Auth Token:    ", &masked_token, 38, is_tok )
                .with_error( self.errors[2].clone() ),
        ];

        build_modal_spec( 62, " ADD / EDIT NPM REGISTRY ", items, true, is_submit, is_cancel )
    }
}

impl FormModel for RegistryForm
{
    fn field_count( &self ) -> usize { 5 }
    fn active_index( &self ) -> usize { self.active_field.to_index() }
    fn set_active_index( &mut self, index: usize )
    {
        self.active_field = RegistryFormField::from_index( index );
    }
    fn field_at_mut( &mut self, index: usize ) -> FormField<'_>
    {
        match index
        {
            0 => FormField::Input( &mut self.name ),
            1 => FormField::Input( &mut self.url ),
            2 => FormField::Input( &mut self.token ),
            3 => FormField::Submit,
            4 => FormField::Cancel,
            _ => panic!( "Index out of bounds" ),
        }
    }
    fn open_dropdown( &mut self ) -> Option<&mut SelectField> { None }
}

impl Form for RegistryForm
{
    fn validate_form( &mut self ) -> bool
    {
        self.validate()
    }

    fn clear_error_at( &mut self, index: usize )
    {
        RegistryForm::clear_error_at( self, index );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganizationFormField
{
    Scope,
    RegistryName,
    Submit,
    Cancel,
}

impl_form_field_enum!(
    OrganizationFormField,
    Scope,
    0 => Scope,
    1 => RegistryName,
    2 => Submit,
    3 => Cancel,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationForm
{
    pub scope: InputField,
    pub registry_name: SelectField,
    pub active_field: OrganizationFormField,
    pub errors: [Option<String>; 2],
}

impl OrganizationForm
{
    pub fn new( scope: String, registry_name: SelectField ) -> Self
    {
        Self {
            scope: InputField::new( scope ),
            registry_name,
            active_field: OrganizationFormField::Scope,
            errors: [None, None],
        }
    }

    pub fn validate( &mut self ) -> bool
    {
        let scope_clean = self
            .scope
            .value
            .trim()
            .strip_prefix( '@' )
            .unwrap_or( self.scope.value.trim() );
        self.errors = [
            validate_required( scope_clean, "Organization scope is required" ),
            validate_required( &self.registry_name.value(), "NPM registry is required" ),
        ];

        self.errors.iter().all( Option::is_none )
    }

    pub fn clear_error_at( &mut self, index: usize )
    {
        if( index < self.errors.len() )
        {
            self.errors[index] = None;
        }
    }

    pub fn to_modal_spec( &self ) -> FormModalSpec<ClickAction>
    {
        let is_scope = self.active_field == OrganizationFormField::Scope;
        let is_reg = self.active_field == OrganizationFormField::RegistryName;
        let is_submit = self.active_field == OrganizationFormField::Submit;
        let is_cancel = self.active_field == OrganizationFormField::Cancel;

        let items = vec![
            FormModalItem::input( 0, "  Org Scope:     ", &self.scope, 38, is_scope )
                .with_error( self.errors[0].clone() ),
            FormModalItem::select( 1, "  NPM Registry:  ", &self.registry_name, 38, is_reg, 8 )
                .with_error( self.errors[1].clone() ),
        ];

        build_modal_spec( 62, " ADD / EDIT NPM ORGANIZATION ", items, true, is_submit, is_cancel )
    }
}

impl FormModel for OrganizationForm
{
    fn field_count( &self ) -> usize { 4 }
    fn active_index( &self ) -> usize { self.active_field.to_index() }
    fn set_active_index( &mut self, index: usize )
    {
        self.active_field = OrganizationFormField::from_index( index );
    }
    fn field_at_mut( &mut self, index: usize ) -> FormField<'_>
    {
        match index
        {
            0 => FormField::Input( &mut self.scope ),
            1 => FormField::Select( &mut self.registry_name ),
            2 => FormField::Submit,
            3 => FormField::Cancel,
            _ => panic!( "Index out of bounds" ),
        }
    }
    fn open_dropdown( &mut self ) -> Option<&mut SelectField>
    {
        if( self.registry_name.is_open ){ Some( &mut self.registry_name ) } else { None }
    }
}

impl Form for OrganizationForm
{
    fn validate_form( &mut self ) -> bool
    {
        self.validate()
    }

    fn clear_error_at( &mut self, index: usize )
    {
        OrganizationForm::clear_error_at( self, index );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateInstanceFormField
{
    Package,
    Version,
    InstanceName,
    Submit,
    Cancel,
}

impl_form_field_enum!(
    CreateInstanceFormField,
    Package,
    0 => Package,
    1 => Version,
    2 => InstanceName,
    3 => Submit,
    4 => Cancel,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateInstanceForm
{
    pub package: InputField,
    pub version: SelectField,
    pub instance_name: InputField,
    pub active_field: CreateInstanceFormField,
    pub last_fetched_package: Option<String>,
    pub errors: [Option<String>; 3],
}

impl CreateInstanceForm
{
    pub fn new() -> Self
    {
        Self {
            package: InputField::new( String::new() ),
            version: SelectField::new( vec!["latest".to_string()], "latest" ),
            instance_name: InputField::new( String::new() ),
            active_field: CreateInstanceFormField::Package,
            last_fetched_package: None,
            errors: [None, None, None],
        }
    }

    pub fn validate( &mut self ) -> bool
    {
        let ver = self.version.value();
        let ver_trimmed = ver.trim();
        let ver_err = if( ver_trimmed.is_empty() || ver_trimmed == "(failed to fetch)" )
        {
            Some( "Valid version is required".to_string() )
        }
        else
        {
            None
        };

        self.errors = [
            validate_required( &self.package.value, "Package name is required" ),
            ver_err,
            None,
        ];

        self.errors.iter().all( Option::is_none )
    }

    pub fn clear_error_at( &mut self, index: usize )
    {
        if( index < self.errors.len() )
        {
            self.errors[index] = None;
        }
    }

    pub fn to_modal_spec( &self ) -> FormModalSpec<ClickAction>
    {
        let is_pkg = self.active_field == CreateInstanceFormField::Package;
        let is_ver = self.active_field == CreateInstanceFormField::Version;
        let is_name = self.active_field == CreateInstanceFormField::InstanceName;
        let is_submit = self.active_field == CreateInstanceFormField::Submit;
        let is_cancel = self.active_field == CreateInstanceFormField::Cancel;

        let items = vec![
            FormModalItem::input( 0, "  Package Name:    ", &self.package, 38, is_pkg )
                .with_error( self.errors[0].clone() ),
            FormModalItem::select( 1, "  Version:         ", &self.version, 38, is_ver, 8 )
                .with_error( self.errors[1].clone() ),
            FormModalItem::input( 2, "  Instance Name:   ", &self.instance_name, 38, is_name )
                .with_error( self.errors[2].clone() ),
        ];

        build_modal_spec( 64, " CREATE NEW SANDBOX INSTANCE ", items, true, is_submit, is_cancel )
    }
}

impl Default for CreateInstanceForm
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl FormModel for CreateInstanceForm
{
    fn field_count( &self ) -> usize { 5 }
    fn active_index( &self ) -> usize { self.active_field.to_index() }
    fn set_active_index( &mut self, index: usize )
    {
        self.active_field = CreateInstanceFormField::from_index( index );
    }
    fn field_at_mut( &mut self, index: usize ) -> FormField<'_>
    {
        match index
        {
            0 => FormField::Input( &mut self.package ),
            1 => FormField::Select( &mut self.version ),
            2 => FormField::Input( &mut self.instance_name ),
            3 => FormField::Submit,
            4 => FormField::Cancel,
            _ => panic!( "Index out of bounds" ),
        }
    }
    fn open_dropdown( &mut self ) -> Option<&mut SelectField>
    {
        if( self.version.is_open ){ Some( &mut self.version ) } else { None }
    }
}

impl Form for CreateInstanceForm
{
    fn validate_form( &mut self ) -> bool
    {
        self.validate()
    }

    fn clear_error_at( &mut self, index: usize )
    {
        CreateInstanceForm::clear_error_at( self, index );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateInstanceFormField
{
    Version,
    Submit,
    Cancel,
}

impl_form_field_enum!(
    UpdateInstanceFormField,
    Version,
    0 => Version,
    1 => Submit,
    2 => Cancel,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInstanceForm
{
    pub version: SelectField,
    pub active_field: UpdateInstanceFormField,
    pub error: Option<String>,
}

impl UpdateInstanceForm
{
    pub fn new( version: SelectField ) -> Self
    {
        Self {
            version,
            active_field: UpdateInstanceFormField::Version,
            error: None,
        }
    }

    pub fn validate( &mut self ) -> bool
    {
        let ver = self.version.value();
        let trimmed = ver.trim();
        self.error = if( trimmed.is_empty()
            || trimmed == "(fetching versions...)"
            || trimmed == "(failed to fetch)" )
        {
            Some( "Target version is required".to_string() )
        }
        else
        {
            None
        };

        self.error.is_none()
    }

    pub fn clear_error_at( &mut self, index: usize )
    {
        if( index == 0 )
        {
            self.error = None;
        }
    }

    pub fn to_modal_spec(
        &self,
        instance_display_name: &str,
        package_name: &str,
        current_version: &str,
    ) -> FormModalSpec<ClickAction>
    {
        let is_ver = self.active_field == UpdateInstanceFormField::Version;
        let is_submit = self.active_field == UpdateInstanceFormField::Submit;
        let is_cancel = self.active_field == UpdateInstanceFormField::Cancel;

        let items = vec![
            FormModalItem::info( format!( "  Instance:        {}", instance_display_name ) ),
            FormModalItem::info( format!( "  Package:         {}", package_name ) ),
            FormModalItem::info( format!(
                "  Current Version: {}",
                if( current_version.is_empty() ){ "latest" } else { current_version }
            ) ),
            FormModalItem::select( 0, "  Target Version:  ", &self.version, 38, is_ver, 8 )
                .with_error( self.error.clone() ),
        ];

        build_modal_spec( 64, " UPDATE SANDBOX INSTANCE ", items, true, is_submit, is_cancel )
    }
}

impl FormModel for UpdateInstanceForm
{
    fn field_count( &self ) -> usize { 3 }
    fn active_index( &self ) -> usize { self.active_field.to_index() }
    fn set_active_index( &mut self, index: usize )
    {
        self.active_field = UpdateInstanceFormField::from_index( index );
    }
    fn field_at_mut( &mut self, index: usize ) -> FormField<'_>
    {
        match index
        {
            0 => FormField::Select( &mut self.version ),
            1 => FormField::Submit,
            2 => FormField::Cancel,
            _ => panic!( "Index out of bounds" ),
        }
    }
    fn open_dropdown( &mut self ) -> Option<&mut SelectField>
    {
        if( self.version.is_open ){ Some( &mut self.version ) } else { None }
    }
}

impl Form for UpdateInstanceForm
{
    fn validate_form( &mut self ) -> bool
    {
        self.validate()
    }

    fn clear_error_at( &mut self, index: usize )
    {
        UpdateInstanceForm::clear_error_at( self, index );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct PortVariableField
{
    pub label: String,
    pub original_key: String,
    pub original_val: String,
    pub field: InputField,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortVariablesForm
{
    pub instance_id: String,
    pub variables: Vec<PortVariableField>,
    pub active_index: usize,
    pub raw_config_json: String,
}

impl PortVariablesForm
{
    pub fn validate( &mut self ) -> bool
    {
        let mut ok = true;
        for var in &mut self.variables
        {
            var.error = None;
            let trimmed = var.field.value.trim();
            match trimmed.parse::<u16>()
            {
                Ok( port ) if( port > 0 ) => {}
                _ =>
                {
                    var.error = Some( "Port must be between 1 and 65535".to_string() );
                    ok = false;
                }
            }
        }

        ok
    }

    pub fn clear_error_at( &mut self, index: usize )
    {
        if let Some( var ) = self.variables.get_mut( index )
        {
            var.error = None;
        }
    }

    pub fn to_modal_spec( &self, instance_display_name: &str ) -> FormModalSpec<ClickAction>
    {
        let vars_len = self.variables.len();
        let is_submit = self.active_index == vars_len;
        let is_cancel = self.active_index == vars_len + 1;

        let mut items = Vec::with_capacity( vars_len + 1 );
        items.push( FormModalItem::info( format!(
            "  Instance: {}",
            instance_display_name
        ) ) );

        for ( i, var ) in self.variables.iter().enumerate()
        {
            let is_sel = self.active_index == i;
            let prompt = format!( "  {:<22}", format!( "{}:", var.label ) );
            items.push(
                FormModalItem::input( i, prompt, &var.field, 38, is_sel )
                    .with_error( var.error.clone() ),
            );
        }

        build_modal_spec( 72, " CONFIGURE REQUIRED PORTS ", items, false, is_submit, is_cancel )
    }
}

impl FormModel for PortVariablesForm
{
    fn field_count( &self ) -> usize { self.variables.len() + 2 }
    fn active_index( &self ) -> usize { self.active_index }
    fn set_active_index( &mut self, index: usize ) { self.active_index = index; }
    fn field_at_mut( &mut self, index: usize ) -> FormField<'_>
    {
        let vars_len = self.variables.len();
        if( index < vars_len )
        {
            FormField::Input( &mut self.variables[index].field )
        }
        else if( index == vars_len )
        {
            FormField::Submit
        }
        else if( index == vars_len + 1 )
        {
            FormField::Cancel
        }
        else
        {
            panic!( "Index out of bounds" )
        }
    }
    fn open_dropdown( &mut self ) -> Option<&mut SelectField> { None }
}

impl Form for PortVariablesForm
{
    fn validate_form( &mut self ) -> bool
    {
        self.validate()
    }

    fn clear_error_at( &mut self, index: usize )
    {
        PortVariablesForm::clear_error_at( self, index );
    }
}

pub trait Form: FormModel + Clone
{
    fn validate_form( &mut self ) -> bool
    {
        true
    }

    fn clear_error_at( &mut self, _index: usize ) {}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveForm
{
    Settings( SettingsForm ),
    Registry( RegistryForm ),
    Org( OrganizationForm ),
    CreateInstance( CreateInstanceForm ),
    UpdateInstance( UpdateInstanceForm ),
    PortVariables( PortVariablesForm ),
}

fn map_key_result<T, F: FnOnce( T ) -> ActiveForm>(
    res: FormKeyResult<T>,
    wrap: F,
) -> FormKeyResult<ActiveForm>
{
    match res
    {
        FormKeyResult::Consumed => FormKeyResult::Consumed,
        FormKeyResult::Submit( updated ) => FormKeyResult::Submit( wrap( updated ) ),
        FormKeyResult::Cancel => FormKeyResult::Cancel,
    }
}

impl ActiveForm
{
    pub fn validate( &mut self ) -> bool
    {
        match self
        {
            ActiveForm::Settings( f ) => f.validate(),
            ActiveForm::Registry( f ) => f.validate(),
            ActiveForm::Org( f ) => f.validate(),
            ActiveForm::CreateInstance( f ) => f.validate(),
            ActiveForm::UpdateInstance( f ) => f.validate(),
            ActiveForm::PortVariables( f ) => f.validate(),
        }
    }

    pub fn clear_error_at( &mut self, index: usize )
    {
        match self
        {
            ActiveForm::Settings( f ) => f.clear_error_at( index ),
            ActiveForm::Registry( f ) => f.clear_error_at( index ),
            ActiveForm::Org( f ) => f.clear_error_at( index ),
            ActiveForm::CreateInstance( f ) => f.clear_error_at( index ),
            ActiveForm::UpdateInstance( f ) => f.clear_error_at( index ),
            ActiveForm::PortVariables( f ) => f.clear_error_at( index ),
        }
    }

    pub fn to_modal_spec( &self, mgr: &TerminalManager ) -> Option<FormModalSpec<ClickAction>>
    {
        match self
        {
            ActiveForm::Settings( f ) => Some( f.to_modal_spec() ),
            ActiveForm::Registry( f ) => Some( f.to_modal_spec() ),
            ActiveForm::Org( f ) => Some( f.to_modal_spec() ),
            ActiveForm::CreateInstance( f ) => Some( f.to_modal_spec() ),
            ActiveForm::UpdateInstance( f ) =>
            {
                let instance = mgr.instances.get( mgr.selected_instance_index )?;
                let display_name = mgr.format_instance_display_name( &instance.id );
                let package_name = instance.package.as_deref().unwrap_or( "unknown" );
                Some( f.to_modal_spec( &display_name, package_name, &instance.version ) )
            }
            ActiveForm::PortVariables( f ) =>
            {
                let display_name = mgr.format_instance_display_name( &f.instance_id );
                Some( f.to_modal_spec( &display_name ) )
            }
        }
    }

    pub fn handle_key( &mut self, key: KeyEvent ) -> FormKeyResult<ActiveForm>
    {
        match self
        {
            ActiveForm::Settings( f ) =>
            {
                map_key_result( handle_key_form_generic( f, key ), ActiveForm::Settings )
            }
            ActiveForm::Registry( f ) =>
            {
                map_key_result( handle_key_form_generic( f, key ), ActiveForm::Registry )
            }
            ActiveForm::Org( f ) =>
            {
                map_key_result( handle_key_form_generic( f, key ), ActiveForm::Org )
            }
            ActiveForm::CreateInstance( f ) =>
            {
                map_key_result( handle_key_form_generic( f, key ), ActiveForm::CreateInstance )
            }
            ActiveForm::UpdateInstance( f ) =>
            {
                map_key_result( handle_key_form_generic( f, key ), ActiveForm::UpdateInstance )
            }
            ActiveForm::PortVariables( f ) =>
            {
                map_key_result( handle_key_form_generic( f, key ), ActiveForm::PortVariables )
            }
        }
    }
}

impl FormModel for ActiveForm
{
    fn field_count( &self ) -> usize
    {
        match self
        {
            ActiveForm::Settings( f ) => f.field_count(),
            ActiveForm::Registry( f ) => f.field_count(),
            ActiveForm::Org( f ) => f.field_count(),
            ActiveForm::CreateInstance( f ) => f.field_count(),
            ActiveForm::UpdateInstance( f ) => f.field_count(),
            ActiveForm::PortVariables( f ) => f.field_count(),
        }
    }

    fn active_index( &self ) -> usize
    {
        match self
        {
            ActiveForm::Settings( f ) => f.active_index(),
            ActiveForm::Registry( f ) => f.active_index(),
            ActiveForm::Org( f ) => f.active_index(),
            ActiveForm::CreateInstance( f ) => f.active_index(),
            ActiveForm::UpdateInstance( f ) => f.active_index(),
            ActiveForm::PortVariables( f ) => f.active_index(),
        }
    }

    fn set_active_index( &mut self, index: usize )
    {
        match self
        {
            ActiveForm::Settings( f ) => f.set_active_index( index ),
            ActiveForm::Registry( f ) => f.set_active_index( index ),
            ActiveForm::Org( f ) => f.set_active_index( index ),
            ActiveForm::CreateInstance( f ) => f.set_active_index( index ),
            ActiveForm::UpdateInstance( f ) => f.set_active_index( index ),
            ActiveForm::PortVariables( f ) => f.set_active_index( index ),
        }
    }

    fn field_at_mut( &mut self, index: usize ) -> FormField<'_>
    {
        match self
        {
            ActiveForm::Settings( f ) => f.field_at_mut( index ),
            ActiveForm::Registry( f ) => f.field_at_mut( index ),
            ActiveForm::Org( f ) => f.field_at_mut( index ),
            ActiveForm::CreateInstance( f ) => f.field_at_mut( index ),
            ActiveForm::UpdateInstance( f ) => f.field_at_mut( index ),
            ActiveForm::PortVariables( f ) => f.field_at_mut( index ),
        }
    }

    fn open_dropdown( &mut self ) -> Option<&mut SelectField>
    {
        match self
        {
            ActiveForm::Settings( f ) => f.open_dropdown(),
            ActiveForm::Registry( f ) => f.open_dropdown(),
            ActiveForm::Org( f ) => f.open_dropdown(),
            ActiveForm::CreateInstance( f ) => f.open_dropdown(),
            ActiveForm::UpdateInstance( f ) => f.open_dropdown(),
            ActiveForm::PortVariables( f ) => f.open_dropdown(),
        }
    }
}

impl Form for ActiveForm
{
    fn validate_form( &mut self ) -> bool
    {
        self.validate()
    }

    fn clear_error_at( &mut self, index: usize )
    {
        ActiveForm::clear_error_at( self, index );
    }
}

pub fn handle_key_form_generic<F: Form + Clone>( form: &mut F, key: KeyEvent ) -> FormKeyResult<F>
{
    let active = form.active_index();

    if( key.modifiers.contains( KeyModifiers::CONTROL ) )
        && let KeyCode::Char( c ) = key.code
    {
        if( c == 'a' || c == 'A' )
        {
            if let FormField::Input( input ) = form.field_at_mut( active )
            {
                input.move_home();
            }
            return FormKeyResult::Consumed;
        }
        if( c == 'e' || c == 'E' )
        {
            if let FormField::Input( input ) = form.field_at_mut( active )
            {
                input.move_end();
            }
            return FormKeyResult::Consumed;
        }
    }

    let dropdown_was_open = form.open_dropdown().is_some();
    let is_edit_key = if( dropdown_was_open )
    {
        key.code == KeyCode::Enter
    }
    else
    {
        matches!(
            key.code,
            KeyCode::Char( _ )
                | KeyCode::Backspace
                | KeyCode::Delete
                | KeyCode::Left
                | KeyCode::Right
        )
    };

    let result = webergency_stack_core::cli::tui::handle_key_form_generic( form, key.code, |f| {
        if( f.validate_form() )
        {
            FormKeyResult::Submit( f.clone() )
        }
        else
        {
            FormKeyResult::Consumed
        }
    } );

    if( is_edit_key )
    {
        form.clear_error_at( active );
    }

    result
}

pub fn handle_click_field_generic<F: Form>(
    form: &mut F,
    idx: usize,
    click_x: usize,
    start_x: usize,
)
{
    let _ = webergency_stack_core::cli::tui::handle_click_field_generic(
        form, idx, 39, click_x, start_x,
    );
}

#[cfg(test)]
mod tests
{
    use super::*;
    use webergency_stack_core::cli::tui::{FormControlSpec, UiCanvas, UiNode};

    fn render_modal_text( spec: FormModalSpec<ClickAction> ) -> String
    {
        let mut canvas = UiCanvas::new( 100, 30 );
        canvas.render_root( &UiNode::FormModal( spec ) );
        let ( frame, _ ) = canvas.into_frame( false );
        frame
    }

    #[test]
    fn test_registry_form_masks_token_and_validates_url_and_token()
    {
        let mut form = RegistryForm::new(
            "my-reg".to_string(),
            String::new(),
            String::new(),
        );

        // Empty URL & token fail validation
        assert!( !form.validate() );
        assert!( form.errors[0].is_none() );
        assert!( form.errors[1].is_some() );
        assert!( form.errors[2].is_some() );

        let rendered_err = render_modal_text( form.to_modal_spec() );
        assert!( rendered_err.contains( "⚠" ) );
        assert!( rendered_err.contains( "Registry URL is required" ) );
        assert!( rendered_err.contains( "Auth token is required" ) );

        // Edit URL (field 1) clears URL error immediately
        form.set_active_index( 1 );
        let _ = handle_key_form_generic(
            &mut form,
            KeyEvent::new( KeyCode::Char( 'h' ), KeyModifiers::NONE ),
        );
        assert!( form.errors[1].is_none() );

        // Non-http(s) URL fails validation
        form.url = InputField::new( "ftp://invalid".to_string() );
        form.token = InputField::new_masked( "npm_secret_token_123".to_string() );
        assert!( !form.validate() );
        assert!( form.errors[1].is_some() );
        assert!( form.errors[2].is_none() );

        // Valid URL & token pass validation, and token is masked with • in to_modal_spec
        form.url = InputField::new( "https://registry.npmjs.org".to_string() );
        assert!( form.validate() );

        let spec = form.to_modal_spec();
        if let FormModalItem::Field {
            control: FormControlSpec::Input( ref tok_field ),
            ..
        } = spec.items[2]
        {
            assert!( tok_field.masked );
            assert!( tok_field.render( 38, false ).contains( '•' ) );
            assert!( !tok_field.render( 38, false ).contains( "npm_secret_token_123" ) );
        }
        else
        {
            panic!( "Expected token input field at index 2" );
        }

        let rendered_ok = render_modal_text( spec );
        assert!( rendered_ok.contains( '•' ) );
        assert!( !rendered_ok.contains( "npm_secret_token_123" ) );
        assert!( !rendered_ok.contains( "⚠" ) );
    }

    #[test]
    fn test_settings_form_validates_required_and_numeric_fields_and_clears_on_edit()
    {
        let mut form = SettingsForm::new(
            SelectField::new( vec!["podman".to_string(), "docker".to_string()], "podman" ),
            InputField::new( String::new() ),
            InputField::new( String::new() ),
            InputField::new( "not-a-number".to_string() ),
            InputField::new( "invalid-mb".to_string() ),
        );

        let res = handle_key_form_generic(
            &mut form,
            KeyEvent::new( KeyCode::Enter, KeyModifiers::NONE ),
        );
        //Runtime is SelectField so Enter opens dropdown; close it and submit from ApiBind
        form.runtime.is_open = false;
        form.set_active_index( 1 );
        assert_eq!( res, FormKeyResult::Consumed );

        let submit_res = handle_key_form_generic(
            &mut form,
            KeyEvent::new( KeyCode::Enter, KeyModifiers::NONE ),
        );
        assert_eq!( submit_res, FormKeyResult::Consumed );
        assert!( form.errors[1].is_some() );
        assert!( form.errors[2].is_some() );
        assert!( form.errors[3].is_some() );
        assert!( form.errors[4].is_some() );

        let rendered = render_modal_text( form.to_modal_spec() );
        assert!( rendered.contains( "⚠ API Bind address is required" ) );
        assert!( rendered.contains( "⚠ Instances path is required" ) );
        assert!( rendered.contains( "⚠ CPU Limit must be an integer percentage" ) );
        assert!( rendered.contains( "⚠ Memory Limit must be an integer (MB)" ) );

        // Typing into ApiBind (index 1) clears errors[1]
        let _ = handle_key_form_generic(
            &mut form,
            KeyEvent::new( KeyCode::Char( '1' ), KeyModifiers::NONE ),
        );
        assert!( form.errors[1].is_none() );

        // Fix all fields and verify Submit succeeds
        form.api_bind = InputField::new( "127.0.0.1:8585".to_string() );
        form.instances_path = InputField::new( "/var/lib/aether".to_string() );
        form.cpu_limit = InputField::new( "200".to_string() );
        form.memory_limit = InputField::new( "1024".to_string() );

        let valid_submit = handle_key_form_generic(
            &mut form,
            KeyEvent::new( KeyCode::Enter, KeyModifiers::NONE ),
        );
        assert!( matches!( valid_submit, FormKeyResult::Submit( _ ) ) );
    }

    #[test]
    fn test_organization_create_update_and_port_forms_validation_and_clear_on_edit()
    {
        // 1. OrganizationForm
        let mut org_form = OrganizationForm::new(
            String::new(),
            SelectField::new( vec!["npm-main".to_string()], "npm-main" ),
        );
        assert!( !org_form.validate() );
        assert!( org_form.errors[0].is_some() );
        assert!( render_modal_text( org_form.to_modal_spec() ).contains( "⚠ Organization scope is required" ) );

        let _ = handle_key_form_generic(
            &mut org_form,
            KeyEvent::new( KeyCode::Char( 'a' ), KeyModifiers::NONE ),
        );
        assert!( org_form.errors[0].is_none() );
        assert!( org_form.validate() );

        // 2. CreateInstanceForm
        let mut create_form = CreateInstanceForm::new();
        assert!( !create_form.validate() );
        assert!( create_form.errors[0].is_some() );
        assert!( render_modal_text( create_form.to_modal_spec() ).contains( "⚠ Package name is required" ) );

        let _ = handle_key_form_generic(
            &mut create_form,
            KeyEvent::new( KeyCode::Char( '@' ), KeyModifiers::NONE ),
        );
        assert!( create_form.errors[0].is_none() );

        // 3. UpdateInstanceForm
        let mut update_form = UpdateInstanceForm::new( SelectField::new(
            vec!["(fetching versions...)".to_string(), "1.2.0".to_string()],
            "(fetching versions...)",
        ) );
        assert!( !update_form.validate() );
        assert!( update_form.error.is_some() );
        assert!(
            render_modal_text( update_form.to_modal_spec( "app [id]", "@org/app", "1.0.0" ) )
                .contains( "⚠ Target version is required" )
        );

        let _ = handle_key_form_generic(
            &mut update_form,
            KeyEvent::new( KeyCode::Right, KeyModifiers::NONE ),
        );
        assert!( update_form.error.is_none() );
        assert!( update_form.validate() );

        // 4. PortVariablesForm
        let mut port_form = PortVariablesForm {
            instance_id: "inst-1".to_string(),
            variables: vec![PortVariableField {
                label: "HTTP_PORT".to_string(),
                original_key: "HTTP_PORT".to_string(),
                original_val: String::new(),
                field: InputField::new( "70000".to_string() ),
                error: None,
            }],
            active_index: 0,
            raw_config_json: "{}".to_string(),
        };
        assert!( !port_form.validate() );
        assert!( port_form.variables[0].error.is_some() );
        assert!(
            render_modal_text( port_form.to_modal_spec( "inst-1" ) )
                .contains( "⚠ Port must be between 1 and 65535" )
        );

        let _ = handle_key_form_generic(
            &mut port_form,
            KeyEvent::new( KeyCode::Backspace, KeyModifiers::NONE ),
        );
        assert!( port_form.variables[0].error.is_none() );
        assert!( port_form.validate() );
    }
}
