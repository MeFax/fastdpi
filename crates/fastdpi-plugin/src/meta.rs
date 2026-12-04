//! Reading and validating the metadata table a plugin chunk returns.

use mlua::{Function, Table, Value};

use crate::PluginError;
use crate::sandbox::truncate_utf8;

/// Longest accepted plugin name.
pub(crate) const MAX_NAME_LEN: usize = 64;
const MAX_VERSION_LEN: usize = 64;
const MAX_AUTHOR_LEN: usize = 256;
const MAX_DESCRIPTION_LEN: usize = 1024;

/// Version reported for plugins that do not declare one.
pub(crate) const DEFAULT_VERSION: &str = "0.0.0";

/// Validated plugin metadata plus the hook functions it declares.
pub(crate) struct Meta {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) description: String,
    pub(crate) author: String,
    pub(crate) on_load: Option<Function>,
    pub(crate) on_connection: Option<Function>,
    pub(crate) on_result: Option<Function>,
}

/// See [`crate::is_valid_plugin_name`].
pub(crate) fn is_valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    name.len() <= MAX_NAME_LEN
        && first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Reads the metadata from the table returned by a plugin chunk.
/// `origin` names the plugin in errors until its own name is known.
pub(crate) fn read(table: &Table, origin: &str) -> Result<Meta, PluginError> {
    let invalid = |name: &str, message: String| PluginError::Invalid {
        name: name.to_owned(),
        message,
    };
    let get = |key: &str, name: &str| -> Result<Value, PluginError> {
        table.raw_get::<Value>(key).map_err(|err| {
            invalid(
                name,
                format!(
                    "cannot read `{key}`: {}",
                    crate::sandbox::summarize_error(&err)
                ),
            )
        })
    };

    let name = match get("name", origin)? {
        Value::String(s) => match s.to_str() {
            Ok(s) if is_valid_name(&s) => str::to_owned(&s),
            _ => {
                return Err(invalid(
                    origin,
                    format!(
                        "`name` must be 1-{MAX_NAME_LEN} ASCII letters, digits, '-' or '_' starting with a letter or digit, got {:?}",
                        s.to_string_lossy()
                    ),
                ));
            }
        },
        Value::Nil => {
            return Err(invalid(
                origin,
                "the returned table has no `name` field".to_owned(),
            ));
        }
        other => {
            return Err(invalid(
                origin,
                format!("`name` must be a string, got {}", other.type_name()),
            ));
        }
    };

    let version = match get("version", &name)? {
        Value::Nil => DEFAULT_VERSION.to_owned(),
        Value::Integer(i) => i.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            let text = s.to_string_lossy();
            let text = text.trim();
            if text.is_empty() {
                DEFAULT_VERSION.to_owned()
            } else {
                text.to_owned()
            }
        }
        other => {
            return Err(invalid(
                &name,
                format!("`version` must be a string, got {}", other.type_name()),
            ));
        }
    };
    let description = text_field(get("description", &name)?, "description", &name)?;
    let author = text_field(get("author", &name)?, "author", &name)?;

    let on_load = function_field(get("on_load", &name)?, "on_load", &name)?;
    let on_connection = function_field(get("on_connection", &name)?, "on_connection", &name)?;
    let on_result = function_field(get("on_result", &name)?, "on_result", &name)?;

    let mut meta = Meta {
        name,
        version,
        description,
        author,
        on_load,
        on_connection,
        on_result,
    };
    truncate_utf8(&mut meta.version, MAX_VERSION_LEN);
    truncate_utf8(&mut meta.author, MAX_AUTHOR_LEN);
    truncate_utf8(&mut meta.description, MAX_DESCRIPTION_LEN);
    Ok(meta)
}

fn text_field(value: Value, field: &str, name: &str) -> Result<String, PluginError> {
    match value {
        Value::Nil => Ok(String::new()),
        Value::String(s) => Ok(s.to_string_lossy().trim().to_owned()),
        other => Err(PluginError::Invalid {
            name: name.to_owned(),
            message: format!("`{field}` must be a string, got {}", other.type_name()),
        }),
    }
}

fn function_field(value: Value, field: &str, name: &str) -> Result<Option<Function>, PluginError> {
    match value {
        Value::Nil => Ok(None),
        Value::Function(f) => Ok(Some(f)),
        other => Err(PluginError::Invalid {
            name: name.to_owned(),
            message: format!("`{field}` must be a function, got {}", other.type_name()),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::is_valid_name;

    #[test]
    fn plugin_names() {
        for good in ["a", "sni-logger", "youtube_boost", "Game-Guard2", "0day"] {
            assert!(is_valid_name(good), "{good}");
        }
        let too_long = "a".repeat(65);
        for bad in [
            "",
            "-x",
            "_x",
            "a b",
            "a/b",
            "..",
            "a.b",
            "ü",
            "a\\b",
            too_long.as_str(),
        ] {
            assert!(!is_valid_name(bad), "{bad}");
        }
    }
}
