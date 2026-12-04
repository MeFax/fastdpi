//! TOML-level merging used by `extends` and by partial-table defaults.

use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize};

/// Deep-merges `overlay` into `base`: when both sides hold a table under the
/// same key the tables merge recursively, anything else (scalars, arrays,
/// type changes) is replaced by the overlay value.
pub(crate) fn merge_tables(base: &mut toml::Table, overlay: toml::Table) {
    for (key, value) in overlay {
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(base_table)), toml::Value::Table(overlay_table)) => {
                merge_tables(base_table, overlay_table);
            }
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

/// Deserializes a (possibly partial) table on top of `base`: keys present in
/// the input replace the corresponding keys of `base`, missing keys keep the
/// value from `base`. Unknown keys are still rejected when `T` uses
/// `deny_unknown_fields`.
///
/// This is how a partial `[http]` table is completed with the HTTP defaults
/// instead of the (TLS) `Default` of its type.
pub(crate) fn overlay<'de, T, D>(base: &T, deserializer: D) -> Result<T, D::Error>
where
    T: Serialize + DeserializeOwned,
    D: Deserializer<'de>,
{
    let given = toml::Table::deserialize(deserializer)?;
    let mut table = toml::Table::try_from(base).map_err(D::Error::custom)?;
    merge_tables(&mut table, given);
    table
        .try_into()
        .map_err(|e: toml::de::Error| D::Error::custom(e.message()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(text: &str) -> toml::Table {
        text.parse().unwrap()
    }

    #[test]
    fn tables_merge_recursively_and_values_replace() {
        let mut base = table(
            r#"
            a = 1
            list = [1, 2, 3]
            [t]
            x = "base"
            y = "base"
            [t.deep]
            k = 1
            "#,
        );
        let over = table(
            r#"
            list = [9]
            new = true
            [t]
            y = "child"
            [t.deep]
            j = 2
            "#,
        );
        merge_tables(&mut base, over);
        let expected = table(
            r#"
            a = 1
            list = [9]
            new = true
            [t]
            x = "base"
            y = "child"
            [t.deep]
            k = 1
            j = 2
            "#,
        );
        assert_eq!(base, expected);
    }

    #[test]
    fn type_changes_replace() {
        let mut base = table("[t]\nx = 1");
        merge_tables(&mut base, table("t = 5"));
        assert_eq!(base, table("t = 5"));
        let mut base = table("t = 5");
        merge_tables(&mut base, table("[t]\nx = 1"));
        assert_eq!(base, table("[t]\nx = 1"));
    }
}
