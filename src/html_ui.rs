use crate::AnalysisReport;

pub fn render_html(initial_report: Option<&AnalysisReport>, live_mode: bool) -> String {
    match initial_report {
        Some(r) => render_html_session(std::slice::from_ref(r), live_mode, ""),
        None => render_html_session(&[], live_mode, ""),
    }
}

pub fn render_html_session(
    initial_reports: &[AnalysisReport],
    live_mode: bool,
    csrf_token: &str,
) -> String {
    let initial_json = if initial_reports.is_empty() {
        "[]".to_string()
    } else {
        serde_json::to_string(initial_reports)
            .unwrap_or_else(|_| "[]".to_string())
            .replace("</", "<\\/")
            .replace("<!--", "<\\!--")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029")
    };

    let template = include_str!("ui_template.html");
    template
        .replace("__PE_LENS_VERSION__", env!("CARGO_PKG_VERSION"))
        .replace("__LIVE_MODE__", if live_mode { "true" } else { "false" })
        .replace("__CSRF_TOKEN__", csrf_token)
        .replace("__INITIAL_REPORTS_JSON__", &initial_json)
}
