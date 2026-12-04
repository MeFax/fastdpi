//! Deep merge used for profile inheritance.

/// Merges `child` into `base`: tables merge recursively, every other value
/// (arrays included) replaces the base value.
pub(crate) fn merge(base: &mut toml::Table, child: toml::Table) {
    for (key, value) in child {
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(base_table)), toml::Value::Table(child_table)) => merge(base_table, child_table),
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::merge;

    #[test]
    fn tables_merge_and_arrays_replace() {
        let mut base: toml::Table = toml::from_str(
            r#"
            name = "base"
            [tls]
            enabled = true
            fallback = ["a", "b"]
            [tls.extra]
            x = 1
            y = 2
            "#,
        )
        .unwrap();
        let child: toml::Table = toml::from_str(
            r#"
            [tls]
            fallback = ["c"]
            [tls.extra]
            y = 3
            "#,
        )
        .unwrap();
        merge(&mut base, child);
        assert_eq!(base["name"].as_str(), Some("base"));
        assert_eq!(base["tls"]["enabled"].as_bool(), Some(true));
        assert_eq!(base["tls"]["fallback"].as_array().unwrap().len(), 1);
        assert_eq!(base["tls"]["extra"]["x"].as_integer(), Some(1));
        assert_eq!(base["tls"]["extra"]["y"].as_integer(), Some(3));
    }

    #[test]
    fn scalar_replaces_table_and_back() {
        let mut base: toml::Table = toml::from_str("a = { b = 1 }\nc = 2").unwrap();
        let child: toml::Table = toml::from_str("a = 5\nc = { d = 1 }").unwrap();
        merge(&mut base, child);
        assert_eq!(base["a"].as_integer(), Some(5));
        assert_eq!(base["c"]["d"].as_integer(), Some(1));
    }
}
