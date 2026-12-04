//! Admin configuration

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::format_description::{BorrowedFormatItem, parse_strftime_owned};
use time::macros::format_description;
use time::{Date, OffsetDateTime, PrimitiveDateTime};

/// Admin dashboard configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminConfig {
    /// Dashboard title
    pub title: String,
    /// Base URL path (e.g., "/admin")
    pub base_path: String,
    /// Theme settings
    pub theme: Theme,
    /// Items per page for lists
    pub items_per_page: usize,
    /// Maximum items per page allowed
    pub max_items_per_page: usize,
    /// Enable search globally
    pub enable_search: bool,
    /// Enable CSV export (off by default: an export is a bulk copy of the
    /// table, so it is opt-in)
    pub enable_export: bool,
    /// Maximum number of rows a single CSV export may contain
    #[serde(default = "default_export_max_rows")]
    pub export_max_rows: usize,
    /// `strftime`-style format for date cells (default `%Y-%m-%d`).
    ///
    /// Supports the POSIX `strftime` specifiers (`%Y`, `%m`, `%d`, `%b`,
    /// `%e`, `%j`, …, with the `%-`, `%_` and `%0` padding flags); see
    /// [`time::format_description::parse_strftime_owned`]. A format it can't
    /// parse leaves values unformatted.
    pub date_format: String,
    /// `strftime`-style format for datetime cells (default
    /// `%Y-%m-%d %H:%M:%S`). Same syntax as [`date_format`](Self::date_format);
    /// `%z` only renders for values that carry an offset.
    pub datetime_format: String,
    /// Logo URL
    pub logo_url: Option<String>,
    /// Favicon URL
    pub favicon_url: Option<String>,
    /// Custom CSS
    pub custom_css: Option<String>,
    /// Custom JavaScript
    pub custom_js: Option<String>,
    /// Footer text
    pub footer_text: Option<String>,
}

/// Default [`AdminConfig::export_max_rows`].
pub const DEFAULT_EXPORT_MAX_ROWS: usize = 10_000;

fn default_export_max_rows() -> usize {
    DEFAULT_EXPORT_MAX_ROWS
}

impl AdminConfig {
    /// Format a raw date value using the configured `date_format`.
    ///
    /// The value is parsed as an ISO-8601 calendar date (`YYYY-MM-DD`; month
    /// and day may be unpadded). If it does not parse, or `date_format` is not
    /// a format the formatter supports, the input is returned unchanged so
    /// unexpected shapes still render.
    pub fn format_date(&self, raw: &str) -> String {
        const DATE: &[BorrowedFormatItem<'_>] =
            format_description!("[year]-[month padding:none]-[day padding:none]");

        let Ok(format) = parse_strftime_owned(&self.date_format) else {
            return raw.to_string();
        };
        Date::parse(raw, DATE)
            .ok()
            .and_then(|d| d.format(&format).ok())
            .unwrap_or_else(|| raw.to_string())
    }

    /// Format a raw datetime value using the configured `datetime_format`.
    ///
    /// Accepts RFC 3339 timestamps (kept in their own offset) and offset-less
    /// `YYYY-MM-DDTHH:MM:SS` values. If the value does not parse, or
    /// `datetime_format` cannot render it (e.g. `%z` for an offset-less value,
    /// or an unsupported specifier), the input is returned unchanged.
    pub fn format_datetime(&self, raw: &str) -> String {
        const NAIVE: &[BorrowedFormatItem<'_>] = format_description!(
            "[year]-[month padding:none]-[day padding:none]T[hour padding:none]:[minute padding:none]:[second padding:none]"
        );

        let Ok(format) = parse_strftime_owned(&self.datetime_format) else {
            return raw.to_string();
        };
        let formatted = if let Ok(dt) = OffsetDateTime::parse(raw, &Rfc3339) {
            dt.format(&format).ok()
        } else if let Ok(dt) = PrimitiveDateTime::parse(raw, NAIVE) {
            dt.format(&format).ok()
        } else {
            None
        };
        formatted.unwrap_or_else(|| raw.to_string())
    }
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            title: "Admin Dashboard".to_string(),
            base_path: "/admin".to_string(),
            theme: Theme::default(),
            items_per_page: 25,
            max_items_per_page: 100,
            enable_search: true,
            enable_export: false,
            export_max_rows: DEFAULT_EXPORT_MAX_ROWS,
            date_format: "%Y-%m-%d".to_string(),
            datetime_format: "%Y-%m-%d %H:%M:%S".to_string(),
            logo_url: None,
            favicon_url: None,
            custom_css: None,
            custom_js: None,
            footer_text: None,
        }
    }
}

/// Theme configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Theme {
    /// Theme name/preset
    pub name: ThemePreset,
    /// Primary color
    pub primary_color: String,
    /// Secondary color
    pub secondary_color: String,
    /// Accent color
    pub accent_color: String,
    /// Background color
    pub background_color: String,
    /// Surface color (cards, etc.)
    pub surface_color: String,
    /// Text color
    pub text_color: String,
    /// Muted text color
    pub text_muted_color: String,
    /// Border color
    pub border_color: String,
    /// Success color
    pub success_color: String,
    /// Warning color
    pub warning_color: String,
    /// Error color
    pub error_color: String,
    /// Sidebar width
    pub sidebar_width: String,
    /// Border radius
    pub border_radius: String,
    /// Font family
    pub font_family: String,
}

impl Default for Theme {
    fn default() -> Self {
        Self::dark()
    }
}

impl Theme {
    /// Dark theme preset
    pub fn dark() -> Self {
        Self {
            name: ThemePreset::Dark,
            primary_color: "#6366f1".to_string(),    // Indigo
            secondary_color: "#8b5cf6".to_string(),  // Violet
            accent_color: "#22d3ee".to_string(),     // Cyan
            background_color: "#0f172a".to_string(), // Slate 900
            surface_color: "#1e293b".to_string(),    // Slate 800
            text_color: "#f8fafc".to_string(),       // Slate 50
            text_muted_color: "#94a3b8".to_string(), // Slate 400
            border_color: "#334155".to_string(),     // Slate 700
            success_color: "#22c55e".to_string(),    // Green
            warning_color: "#f59e0b".to_string(),    // Amber
            error_color: "#ef4444".to_string(),      // Red
            sidebar_width: "260px".to_string(),
            border_radius: "0.5rem".to_string(),
            font_family: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
                .to_string(),
        }
    }

    /// Light theme preset
    pub fn light() -> Self {
        Self {
            name: ThemePreset::Light,
            primary_color: "#4f46e5".to_string(),    // Indigo
            secondary_color: "#7c3aed".to_string(),  // Violet
            accent_color: "#0891b2".to_string(),     // Cyan
            background_color: "#f8fafc".to_string(), // Slate 50
            surface_color: "#ffffff".to_string(),    // White
            text_color: "#0f172a".to_string(),       // Slate 900
            text_muted_color: "#64748b".to_string(), // Slate 500
            border_color: "#e2e8f0".to_string(),     // Slate 200
            success_color: "#16a34a".to_string(),    // Green
            warning_color: "#d97706".to_string(),    // Amber
            error_color: "#dc2626".to_string(),      // Red
            sidebar_width: "260px".to_string(),
            border_radius: "0.5rem".to_string(),
            font_family: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
                .to_string(),
        }
    }

    /// Corporate blue theme
    pub fn corporate() -> Self {
        Self {
            name: ThemePreset::Corporate,
            primary_color: "#2563eb".to_string(),    // Blue
            secondary_color: "#1d4ed8".to_string(),  // Blue darker
            accent_color: "#0ea5e9".to_string(),     // Sky
            background_color: "#f1f5f9".to_string(), // Slate 100
            surface_color: "#ffffff".to_string(),
            text_color: "#1e293b".to_string(),       // Slate 800
            text_muted_color: "#64748b".to_string(), // Slate 500
            border_color: "#cbd5e1".to_string(),     // Slate 300
            success_color: "#059669".to_string(),    // Emerald
            warning_color: "#ca8a04".to_string(),    // Yellow
            error_color: "#dc2626".to_string(),      // Red
            sidebar_width: "240px".to_string(),
            border_radius: "0.375rem".to_string(),
            font_family:
                "'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
                    .to_string(),
        }
    }

    /// Generate CSS variables
    pub fn to_css_variables(&self) -> String {
        format!(
            r#":root {{
  --admin-primary: {};
  --admin-secondary: {};
  --admin-accent: {};
  --admin-bg: {};
  --admin-surface: {};
  --admin-text: {};
  --admin-text-muted: {};
  --admin-border: {};
  --admin-success: {};
  --admin-warning: {};
  --admin-error: {};
  --admin-sidebar-width: {};
  --admin-radius: {};
  --admin-font: {};
}}"#,
            self.primary_color,
            self.secondary_color,
            self.accent_color,
            self.background_color,
            self.surface_color,
            self.text_color,
            self.text_muted_color,
            self.border_color,
            self.success_color,
            self.warning_color,
            self.error_color,
            self.sidebar_width,
            self.border_radius,
            self.font_family,
        )
    }
}

/// Theme presets
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemePreset {
    #[default]
    Dark,
    Light,
    Corporate,
    Custom,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_date_uses_the_default_strftime_format() {
        let config = AdminConfig::default();
        assert_eq!(config.format_date("2026-01-02"), "2026-01-02");
        assert_eq!(config.format_date("2026-1-2"), "2026-01-02");
        assert_eq!(config.format_date("not a date"), "not a date");
        assert_eq!(config.format_date("2026-02-30"), "2026-02-30");
    }

    #[test]
    fn format_date_honours_a_custom_strftime_format() {
        let config = AdminConfig {
            date_format: "%d/%m/%Y (%a %b %-d)".to_string(),
            ..AdminConfig::default()
        };
        assert_eq!(config.format_date("2026-01-02"), "02/01/2026 (Fri Jan 2)");
    }

    #[test]
    fn format_datetime_uses_the_default_strftime_format() {
        let config = AdminConfig::default();
        assert_eq!(
            config.format_datetime("2026-01-02T03:04:05.678Z"),
            "2026-01-02 03:04:05"
        );
        // RFC 3339 values keep their own offset, as with chrono.
        assert_eq!(
            config.format_datetime("2026-01-02T03:04:05+02:00"),
            "2026-01-02 03:04:05"
        );
        assert_eq!(
            config.format_datetime("2026-01-02 03:04:05z"),
            "2026-01-02 03:04:05"
        );
        assert_eq!(
            config.format_datetime("2026-01-02T03:04:05"),
            "2026-01-02 03:04:05"
        );
        assert_eq!(config.format_datetime("yesterday"), "yesterday");
    }

    #[test]
    fn format_datetime_honours_a_custom_strftime_format() {
        let config = AdminConfig {
            datetime_format: "%d.%m.%Y %I:%M %p %z".to_string(),
            ..AdminConfig::default()
        };
        assert_eq!(
            config.format_datetime("2026-01-02T15:04:05-05:30"),
            "02.01.2026 03:04 PM -0530"
        );
        // An offset-less value cannot render `%z`: shown as-is, not a panic.
        assert_eq!(
            config.format_datetime("2026-01-02T15:04:05"),
            "2026-01-02T15:04:05"
        );
    }

    #[test]
    fn unsupported_format_leaves_values_unformatted() {
        let config = AdminConfig {
            date_format: "%Q".to_string(),
            datetime_format: "%Y %Z".to_string(),
            ..AdminConfig::default()
        };
        assert_eq!(config.format_date("2026-01-02"), "2026-01-02");
        assert_eq!(
            config.format_datetime("2026-01-02T03:04:05Z"),
            "2026-01-02T03:04:05Z"
        );
    }

    #[test]
    fn test_default_config() {
        let config = AdminConfig::default();
        assert_eq!(config.title, "Admin Dashboard");
        assert_eq!(config.base_path, "/admin");
        assert_eq!(config.items_per_page, 25);
        assert!(!config.enable_export, "export must be opt-in");
        assert_eq!(config.export_max_rows, DEFAULT_EXPORT_MAX_ROWS);
    }

    #[test]
    fn test_theme_presets() {
        let dark = Theme::dark();
        assert_eq!(dark.name, ThemePreset::Dark);

        let light = Theme::light();
        assert_eq!(light.name, ThemePreset::Light);
    }

    #[test]
    fn test_css_variables() {
        let theme = Theme::dark();
        let css = theme.to_css_variables();
        assert!(css.contains("--admin-primary:"));
        assert!(css.contains("--admin-bg:"));
    }
}
