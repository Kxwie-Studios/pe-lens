use crate::AnalysisReport;

pub fn render_html(initial_report: Option<&AnalysisReport>, live_mode: bool) -> String {
    let initial_json = match initial_report {
        Some(r) => serde_json::to_string(r)
            .unwrap_or_else(|_| "null".to_string())
            .replace("</", "<\\/"),
        None => "null".to_string(),
    };

    let template = include_str!("ui_template.html");
    template
        .replace("__INITIAL_REPORT_JSON__", &initial_json)
        .replace("__LIVE_MODE__", if live_mode { "true" } else { "false" })
        .replace("__PE_LENS_VERSION__", env!("CARGO_PKG_VERSION"))
}
