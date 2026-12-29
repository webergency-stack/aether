use crate::terminal::table;
use crate::terminal::{ClickAction, TerminalManager};
use webergency_stack_core::cli::tui::{
    DataTableRow, DataTableSpec, InteractiveHeader, InteractiveLine, PaginatorStyle, UiNode,
    update_scroll_offset,
};

pub fn build_left_header(left_width: usize) -> InteractiveHeader<ClickAction> {
    let cols = table::certificates_columns();
    let layout = table::compute_layout(&cols, left_width.saturating_sub(1));
    InteractiveHeader::plain(format!(" {}", layout.build_header(&cols)))
}

pub fn build_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    update_scroll_offset(
        mgr.selected_certificate_index,
        &mut mgr.scroll_certificate_offset,
        view_height,
        mgr.certificates.len(),
    );
    let scroll_offset = mgr.scroll_certificate_offset;
    let total_items = mgr.certificates.len();

    let cols = table::certificates_columns();
    let layout = table::compute_layout(&cols, left_width.saturating_sub(1));

    let mut rows = Vec::with_capacity(view_height);
    for i in 0..view_height {
        let idx = scroll_offset + i;
        if idx < total_items {
            let cert = &mgr.certificates[idx];
            let is_selected = idx == mgr.selected_certificate_index;

            let name_width = layout.width(0).max(2);
            let exp_width = layout.width(1).max(1);
            let prefix = if is_selected { "·" } else { " " };
            let display_name = format!("{}{}", prefix, cert.name);
            let name_val: String = display_name.chars().take(name_width).collect();
            let exp_val: String = cert.expiration.chars().take(exp_width).collect();

            let values = vec![name_val, exp_val];
            let display_line = layout.build_row(&cols, &values);
            let line = mgr.finalize_row_line(is_selected, &display_line, left_width);
            rows.push(DataTableRow::new(
                line,
                Some(ClickAction::SelectCertificateRow(idx)),
            ));
        }
    }

    UiNode::DataTable(DataTableSpec {
        rows,
        scroll_offset,
        total_items,
        paginator_style: PaginatorStyle::MoreAboveBelow,
        empty_lines: Vec::new(),
        z_index: 0,
    })
}

pub fn build_right_pane(
    mgr: &mut TerminalManager,
    _right_width: usize,
    _view_height: usize,
) -> UiNode<ClickAction> {
    let mut lines = Vec::new();

    if let Some(cert) = mgr.certificates.get(mgr.selected_certificate_index) {
        lines.push(InteractiveLine::plain(
            " \x1b[1;36mCERTIFICATE INFORMATION\x1b[0m",
        ));
        lines.push(InteractiveLine::plain(String::new()));
        lines.push(InteractiveLine::plain(format!(
            "   \x1b[1mCertificate Name:\x1b[0m   {}",
            cert.name
        )));
        lines.push(InteractiveLine::plain(format!(
            "   \x1b[1mExpiration Date:\x1b[0m    {}",
            cert.expiration
        )));
        lines.push(InteractiveLine::plain(format!(
            "   \x1b[1mCertificate Store:\x1b[0m  {} (ACMEv2 / Custom / Root CA)",
            aether_common::system::ingress::DEFAULT_CERT_STORAGE_DIR
        )));
        lines.push(InteractiveLine::plain(String::new()));
        lines.push(InteractiveLine::plain(" \x1b[1;33mCOVERED DOMAINS\x1b[0m"));
        lines.push(InteractiveLine::plain(String::new()));

        for domain in &cert.domains {
            lines.push(InteractiveLine::plain(format!("   • {}", domain)));
        }

        lines.push(InteractiveLine::plain(String::new()));
        lines.push(InteractiveLine::plain(
            " \x1b[1;35mAVAILABLE ACTIONS\x1b[0m",
        ));
        lines.push(InteractiveLine::plain(String::new()));
        lines.push(
            InteractiveLine::plain("   \x1b[1m[x] Clear/Delete Certificate\x1b[0m").with_span(
                3..31,
                0,
                ClickAction::TriggerKey('x'),
            ),
        );
        lines.push(InteractiveLine::plain(
            "       Removes this certificate from aether-ingress storage (ACMEv2 / Custom / Root CA).",
        ));
        lines.push(InteractiveLine::plain(
            "       Any enabled instances using these domains will prevent deletion.",
        ));
    } else {
        lines.push(InteractiveLine::plain(
            " \x1b[1;90mNo certificate selected\x1b[0m",
        ));
    }

    UiNode::InteractiveLines(lines)
}
