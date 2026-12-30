//! JSON output, written by hand: just enough for the snapshot commands.

pub use kide::format::snapshot::json_string as string;

/// An object of fields whose values are JSON already.
pub fn object(fields: &[(&str, String)]) -> String {
    let field = |(k, v): &(&str, String)| format!("{}:{v}", string(k));
    format!("{{{}}}", join(fields.iter().map(field)))
}

pub fn array(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", join(items))
}

/// An array of strings.
pub fn strings(items: impl IntoIterator<Item = impl ToString>) -> String {
    array(items.into_iter().map(|s| string(&s.to_string())))
}

/// A string, or `null`.
pub fn optional(s: Option<impl ToString>) -> String {
    s.map_or("null".into(), |s| string(&s.to_string()))
}

fn join(items: impl IntoIterator<Item = String>) -> String {
    items.into_iter().collect::<Vec<_>>().join(",")
}
