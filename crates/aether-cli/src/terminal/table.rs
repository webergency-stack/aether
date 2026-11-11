pub use webergency_stack_core::cli::tui::{ColumnAlign, ColumnDef, SortDirection, compute_layout};

/// Column indices for the instances table.
#[allow(dead_code)]
pub const INST_COL_STATUS: usize = 0;
#[allow(dead_code)]
pub const INST_COL_NAME: usize = 1;
#[allow(dead_code)]
pub const INST_COL_VERSION: usize = 2;
#[allow(dead_code)]
pub const INST_COL_PACKAGE: usize = 3;
#[allow(dead_code)]
pub const INST_COL_UPTIME: usize = 4;
#[allow(dead_code)]
pub const INST_COL_CPU: usize = 5;
#[allow(dead_code)]
pub const INST_COL_MEM: usize = 6;
#[allow(dead_code)]
pub const INST_COL_RSS: usize = 7;

pub fn processes_columns() -> Vec<ColumnDef> {
    vec![
        ColumnDef {
            header: "PID",
            align: ColumnAlign::Right,
            min_width: 6,
            max_width: 6,
            priority: 10,
            flexible: false,
        },
        ColumnDef {
            header: "PPID",
            align: ColumnAlign::Right,
            min_width: 6,
            max_width: 6,
            priority: 4,
            flexible: false,
        },
        ColumnDef {
            header: "CPU%",
            align: ColumnAlign::Right,
            min_width: 6,
            max_width: 6,
            priority: 9,
            flexible: false,
        },
        ColumnDef {
            header: "MEM%",
            align: ColumnAlign::Right,
            min_width: 6,
            max_width: 6,
            priority: 7,
            flexible: false,
        },
        ColumnDef {
            header: "RSS",
            align: ColumnAlign::Right,
            min_width: 8,
            max_width: 8,
            priority: 5,
            flexible: false,
        },
        ColumnDef {
            header: "STATE",
            align: ColumnAlign::Right,
            min_width: 5,
            max_width: 5,
            priority: 6,
            flexible: false,
        },
        ColumnDef {
            header: "UPTIME",
            align: ColumnAlign::Right,
            min_width: 8,
            max_width: 8,
            priority: 3,
            flexible: false,
        },
        ColumnDef {
            header: "COMMAND",
            align: ColumnAlign::Left,
            min_width: 12,
            max_width: usize::MAX,
            priority: 10,
            flexible: true,
        },
    ]
}

pub fn instances_columns() -> Vec<ColumnDef> {
    vec![
        ColumnDef {
            header: "●",
            align: ColumnAlign::Left,
            min_width: 1,
            max_width: 1,
            priority: 10,
            flexible: false,
        },
        ColumnDef {
            header: "INSTANCE",
            align: ColumnAlign::Left,
            min_width: 10,
            max_width: usize::MAX,
            priority: 9,
            flexible: true,
        },
        ColumnDef {
            header: "VERSION",
            align: ColumnAlign::Right,
            min_width: 8,
            max_width: 16,
            priority: 7,
            flexible: true,
        },
        ColumnDef {
            header: "PACKAGE",
            align: ColumnAlign::Left,
            min_width: 12,
            max_width: 30,
            priority: 5,
            flexible: true,
        },
        ColumnDef {
            header: "UPTIME",
            align: ColumnAlign::Right,
            min_width: 6,
            max_width: 8,
            priority: 6,
            flexible: true,
        },
        ColumnDef {
            header: "CPU%",
            align: ColumnAlign::Right,
            min_width: 5,
            max_width: 6,
            priority: 4,
            flexible: false,
        },
        ColumnDef {
            header: "MEM%",
            align: ColumnAlign::Right,
            min_width: 5,
            max_width: 6,
            priority: 3,
            flexible: false,
        },
        ColumnDef {
            header: "RSS",
            align: ColumnAlign::Right,
            min_width: 4,
            max_width: 6,
            priority: 2,
            flexible: false,
        },
    ]
}

pub fn services_columns() -> Vec<ColumnDef> {
    vec![
        ColumnDef {
            header: "UNIT",
            align: ColumnAlign::Left,
            min_width: 14,
            max_width: usize::MAX,
            priority: 10,
            flexible: true,
        },
        ColumnDef {
            header: "LOAD",
            align: ColumnAlign::Right,
            min_width: 8,
            max_width: 8,
            priority: 4,
            flexible: false,
        },
        ColumnDef {
            header: "ACTIVE",
            align: ColumnAlign::Right,
            min_width: 8,
            max_width: 8,
            priority: 8,
            flexible: false,
        },
        ColumnDef {
            header: "SUB",
            align: ColumnAlign::Right,
            min_width: 8,
            max_width: 8,
            priority: 6,
            flexible: false,
        },
        ColumnDef {
            header: "UPTIME",
            align: ColumnAlign::Right,
            min_width: 8,
            max_width: 8,
            priority: 5,
            flexible: false,
        },
    ]
}

pub fn certificates_columns() -> Vec<ColumnDef> {
    vec![
        ColumnDef {
            header: "CERTIFICATE DOMAIN",
            align: ColumnAlign::Left,
            min_width: 16,
            max_width: usize::MAX,
            priority: 10,
            flexible: true,
        },
        ColumnDef {
            header: "EXPIRATION DATE",
            align: ColumnAlign::Right,
            min_width: 24,
            max_width: 24,
            priority: 8,
            flexible: false,
        },
    ]
}
