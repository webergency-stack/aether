use super::utils::StringExt;

#[derive(Clone, Copy, PartialEq)]
pub enum ColumnAlign {
    Left,
    Right,
}

pub struct ColumnDef {
    pub header:    &'static str,
    pub align:     ColumnAlign,
    pub min_width: usize,
    pub max_width: usize,
    pub priority:  u8,    // higher = stays visible longer when space is tight
    pub flexible:  bool,  // can grow beyond min_width to fill available space
}

pub struct ComputedLayout {
    pub widths:  Vec<usize>,
    pub visible: Vec<bool>,
}

impl ComputedLayout {
    /// Build a full row string from cell values, skipping hidden columns.
    pub fn build_row(&self, columns: &[ColumnDef], values: &[String]) -> String {
        let mut parts = Vec::new();
        for (i, col) in columns.iter().enumerate() {
            if !self.visible[i] { continue; }
            let w = self.widths[i];
            let val = values.get(i).map(|s| s.as_str()).unwrap_or("");
            let cell = match col.align {
                ColumnAlign::Left  => val.pad_end(w),
                ColumnAlign::Right => val.pad_start(w),
            };
            parts.push(cell);
        }
        parts.join(" ")
    }

    /// Build the header row from column definitions.
    pub fn build_header(&self, columns: &[ColumnDef]) -> String {
        let headers: Vec<String> = columns.iter()
            .map(|col| col.header.to_string())
            .collect();
        self.build_row(columns, &headers)
    }

    /// Check if a column at the given index is visible.
    #[allow(dead_code)]
    pub fn is_visible(&self, idx: usize) -> bool {
        self.visible.get(idx).copied().unwrap_or(false)
    }

    /// Get the computed width for a column index.
    #[allow(dead_code)]
    pub fn width(&self, idx: usize) -> usize {
        self.widths.get(idx).copied().unwrap_or(0)
    }
}

/// Compute a table layout given column definitions and available width.
///
/// Algorithm:
/// 1. Start with all columns visible at min_width.
/// 2. If total exceeds available, hide lowest-priority columns until it fits.
/// 3. Distribute remaining space to flexible columns proportionally, up to max_width.
/// 4. Give any leftover to the highest-priority flexible column.
pub fn compute_layout(columns: &[ColumnDef], available_width: usize) -> ComputedLayout {
    let mut visible = vec![true; columns.len()];
    let mut widths: Vec<usize> = columns.iter().map(|c| c.min_width).collect();

    // Phase 1: Hide lowest-priority columns until we fit
    loop {
        let total = total_width(&widths, &visible);
        if total <= available_width { break; }

        // Find lowest priority visible column
        let removable = columns.iter().enumerate()
            .filter(|(i, _)| visible[*i])
            .min_by_key(|(_, c)| c.priority);

        if let Some((idx, _)) = removable {
            let visible_count = visible.iter().filter(|&&v| v).count();
            if visible_count <= 1 { break; }
            visible[idx] = false;
            widths[idx] = 0;
        } else {
            break;
        }
    }

    // Phase 2: Distribute remaining space to flexible columns, up to max_width
    loop {
        let total = total_width(&widths, &visible);
        let remaining = available_width.saturating_sub(total);
        if remaining == 0 { break; }

        let mut growable: Vec<usize> = columns.iter().enumerate()
            .filter(|(i, c)| visible[*i] && c.flexible && widths[*i] < c.max_width)
            .map(|(i, _)| i)
            .collect();

        if growable.is_empty() { break; }

        // Sort by priority descending so highest-priority columns grow first
        growable.sort_by(|a, b| columns[*b].priority.cmp(&columns[*a].priority));

        let per_col = (remaining / growable.len()).max(1);
        let mut grew = false;
        for &idx in &growable {
            let can_grow = columns[idx].max_width.saturating_sub(widths[idx]);
            let space_left = available_width.saturating_sub(total_width(&widths, &visible));
            let grow = per_col.min(can_grow).min(space_left);
            if grow > 0 {
                widths[idx] += grow;
                grew = true;
            }
        }
        if !grew { break; }
    }

    // Phase 3: Give any remaining to the highest-priority flexible column
    let total = total_width(&widths, &visible);
    let remaining = available_width.saturating_sub(total);
    if remaining > 0 {
        if let Some((idx, _)) = columns.iter().enumerate()
            .filter(|(i, c)| visible[*i] && c.flexible)
            .max_by_key(|(_, c)| c.priority)
        {
            widths[idx] += remaining;
        }
    }

    ComputedLayout { widths, visible }
}

/// Calculate total rendered width: sum of visible column widths + 1-char separator between each.
fn total_width(widths: &[usize], visible: &[bool]) -> usize {
    let visible_widths: Vec<usize> = widths.iter().zip(visible.iter())
        .filter(|&(_, v)| *v)
        .map(|(&w, _)| w)
        .collect();
    let sum: usize = visible_widths.iter().sum();
    let separators = visible_widths.len().saturating_sub(1);
    sum + separators
}

// ─────────────────────────────────────────────
// Instance table column definitions
// ─────────────────────────────────────────────

/// Column indices for the instances table.
#[allow(dead_code)]
pub const INST_COL_STATUS:  usize = 0;
#[allow(dead_code)]
pub const INST_COL_NAME:    usize = 1;
#[allow(dead_code)]
pub const INST_COL_VERSION: usize = 2;
#[allow(dead_code)]
pub const INST_COL_PACKAGE: usize = 3;
#[allow(dead_code)]
pub const INST_COL_UPTIME:  usize = 4;
#[allow(dead_code)]
pub const INST_COL_CPU:     usize = 5;
#[allow(dead_code)]
pub const INST_COL_MEM:     usize = 6;
#[allow(dead_code)]
pub const INST_COL_RSS:     usize = 7;

pub fn instances_columns() -> Vec<ColumnDef> {
    vec![
        ColumnDef { header: "●",        align: ColumnAlign::Left,  min_width: 1,  max_width: 1,          priority: 10, flexible: false },
        ColumnDef { header: "INSTANCE", align: ColumnAlign::Left,  min_width: 10, max_width: usize::MAX, priority: 9,  flexible: true  },
        ColumnDef { header: "VERSION",  align: ColumnAlign::Right, min_width: 8,  max_width: 16,         priority: 7,  flexible: true  },
        ColumnDef { header: "PACKAGE",  align: ColumnAlign::Left,  min_width: 12, max_width: 30,         priority: 5,  flexible: true  },
        ColumnDef { header: "UPTIME",   align: ColumnAlign::Right, min_width: 6,  max_width: 8,          priority: 6,  flexible: true  },
        ColumnDef { header: "CPU%",     align: ColumnAlign::Right, min_width: 5,  max_width: 6,          priority: 4,  flexible: false },
        ColumnDef { header: "MEM%",     align: ColumnAlign::Right, min_width: 5,  max_width: 6,          priority: 3,  flexible: false },
        ColumnDef { header: "RSS",      align: ColumnAlign::Right, min_width: 4,  max_width: 6,          priority: 2,  flexible: false },
    ]
}
