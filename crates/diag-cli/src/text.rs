//! Localized text for the CLI: help strings, human-readable output and
//! CLI-owned error messages. Machine-readable JSON output keeps stable
//! English keys; only the human-facing presentation is translated.
//!
//! The canonical catalog key is the English source string. Missing keys fall
//! back to English so new messages never break the CLI.

use diag_core::i18n::{interpolate, Lang};
use std::sync::atomic::{AtomicU8, Ordering};

mod zh;

static LANG: AtomicU8 = AtomicU8::new(0);

/// Set the process-wide CLI language. Called once during start-up.
pub fn set_lang(lang: Lang) {
    LANG.store(
        match lang {
            Lang::En => 0,
            Lang::ZhCn => 1,
        },
        Ordering::Relaxed,
    );
}

pub fn lang() -> Lang {
    if LANG.load(Ordering::Relaxed) == 1 {
        Lang::ZhCn
    } else {
        Lang::En
    }
}

fn lookup(key: &str) -> Option<&'static str> {
    match lang() {
        Lang::En => None,
        Lang::ZhCn => zh::lookup(key),
    }
}

/// Translate an English source string.
pub fn t(key: &str) -> String {
    lookup(key).unwrap_or(key).to_string()
}

/// Translate a template and interpolate `{name}` placeholders.
pub fn tf(key: &str, vars: &[(&str, &str)]) -> String {
    interpolate(&t(key), vars)
}

/// Localize a free-form English string produced by a core crate (error
/// details, adapter messages, finding titles, notes) with the diag-core
/// catalog. Unknown strings are returned unchanged.
pub fn lt(text: &str) -> String {
    diag_core::i18n::localize_text(lang(), text)
}

/// Detect the language requested by the raw command line (`--lang <tag>` or
/// `--lang=<tag>`) or the `DIAGHARBOR_LANG` environment variable.
pub fn detect_lang(args: &[std::ffi::OsString]) -> Lang {
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        let Some(s) = arg.to_str() else { continue };
        if s == "--lang" {
            if let Some(value) = iter.next().and_then(|v| v.to_str()) {
                if let Some(lang) = Lang::parse(value) {
                    return lang;
                }
            }
        } else if let Some(value) = s.strip_prefix("--lang=") {
            if let Some(lang) = Lang::parse(value) {
                return lang;
            }
        }
    }
    Lang::from_env().unwrap_or(Lang::En)
}

fn localize_one(cmd: clap::Command) -> clap::Command {
    let mut cmd = cmd;
    if let Some(about) = cmd.get_about().map(|s| s.to_string()) {
        if let Some(zh) = lookup(&about) {
            cmd = cmd.about(zh);
        }
    }
    if let Some(long_about) = cmd.get_long_about().map(|s| s.to_string()) {
        if let Some(zh) = lookup(&long_about) {
            cmd = cmd.long_about(zh);
        }
    }
    let arg_ids: Vec<String> = cmd
        .get_arguments()
        .map(|a| a.get_id().as_str().to_string())
        .collect();
    for id in arg_ids {
        cmd = cmd.mut_arg(id.as_str(), |a| {
            let mut a = a;
            if let Some(help) = a.get_help().map(|s| s.to_string()) {
                if let Some(zh) = lookup(&help) {
                    a = a.help(zh);
                }
            }
            if let Some(long_help) = a.get_long_help().map(|s| s.to_string()) {
                if let Some(zh) = lookup(&long_help) {
                    a = a.long_help(zh);
                }
            }
            let heading = if a.is_positional() {
                "参数"
            } else {
                "选项"
            };
            a.help_heading(heading)
        });
    }
    cmd = cmd.subcommand_help_heading("子命令");
    cmd = cmd.help_template(
        "{name} {version}\n{about-with-newline}\n用法：{usage}\n\n{all-args}{after-help}",
    );
    let subs: Vec<String> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();
    for name in subs {
        cmd = cmd.mut_subcommand(name.as_str(), localize_one);
    }
    cmd
}

/// Localize the clap command tree (about, help texts, headings) for `--lang`.
pub fn localize_command(cmd: clap::Command) -> clap::Command {
    if lang() == Lang::En {
        return cmd;
    }
    let mut built = cmd;
    built.build();
    localize_one(built)
}

/// Translate the most common clap-generated parse error phrasing. Clap has no
/// built-in message catalog, so anything not covered here falls back to the
/// original English wording (see docs/LOCALIZATION.md).
pub fn localize_clap_error(rendered: &str) -> String {
    if lang() == Lang::En {
        return rendered.to_string();
    }
    let mut out = rendered.to_string();
    let replacements: &[(&str, &str)] = &[
        ("error: ", "错误："),
        (
            "For more information, try '--help'.",
            "更多信息请尝试 '--help'。",
        ),
        ("Usage: ", "用法："),
        (
            "the following required arguments were not provided:",
            "缺少以下必需参数：",
        ),
        ("unexpected argument", "未知参数"),
        ("invalid value", "无效的值"),
        ("possible values:", "可选值："),
        ("tip: ", "提示："),
    ];
    for (en, zh) in replacements {
        out = out.replace(en, zh);
    }
    out
}

/// Whether the Chinese catalog contains an entry for `key` (used by tests to
/// keep CLI help fully translated).
#[cfg(test)]
pub fn has_translation(key: &str) -> bool {
    zh::lookup(key).is_some()
}
