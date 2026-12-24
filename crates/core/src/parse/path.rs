//! A deliberately small path language for JSON:
//! `messages[-1].content`, `choices[0].delta.text`, `files[*].name`.

use serde_json::Value;

pub fn select<'a>(root: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut found = vec![root];
    for segment in path.split('.') {
        let (key, mut brackets) = match segment.find('[') {
            Some(i) => segment.split_at(i),
            None => (segment, ""),
        };
        if !key.is_empty() {
            found = found.into_iter().filter_map(|v| v.get(key)).collect();
        }
        while let Some(rest) = brackets.strip_prefix('[') {
            let Some((index, after)) = rest.split_once(']') else {
                return vec![];
            };
            found = found
                .into_iter()
                .filter_map(Value::as_array)
                .flat_map(|items| pick(items, index))
                .collect();
            brackets = after;
        }
    }
    found.retain(|v| !v.is_null());
    found
}

fn pick<'a>(items: &'a [Value], index: &str) -> Vec<&'a Value> {
    if index == "*" {
        return items.iter().collect();
    }
    let Ok(i) = index.parse::<i64>() else {
        return vec![];
    };
    let i = if i < 0 { i + items.len() as i64 } else { i };
    usize::try_from(i)
        .ok()
        .and_then(|i| items.get(i))
        .into_iter()
        .collect()
}

pub fn first<'a>(root: &'a Value, paths: &[String]) -> Option<&'a Value> {
    paths.iter().find_map(|p| select(root, p).first().copied())
}

pub fn first_string(root: &Value, paths: &[String]) -> Option<String> {
    paths
        .iter()
        .flat_map(|p| select(root, p))
        .find_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
}

/// Adds every number the paths reach. `None` when there are none.
pub fn sum(root: &Value, paths: &[String]) -> Option<u64> {
    paths
        .iter()
        .flat_map(|p| select(root, p))
        .filter_map(Value::as_u64)
        .reduce(|a, b| a + b)
}

/// Evaluates `path=value` against strings, numbers and booleans.
pub fn holds(root: &Value, condition: &str) -> bool {
    let Some((path, want)) = condition.split_once('=') else {
        return false;
    };
    select(root, path).iter().any(|v| match v {
        Value::String(s) => s == want,
        Value::Bool(b) => want == if *b { "true" } else { "false" },
        Value::Number(n) => n.to_string() == want,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn walks_keys_indexes_and_wildcards() {
        let v = json!({"m": [{"c": "a"}, {"c": "b", "n": 3}], "done": true});
        assert_eq!(select(&v, "m[-1].c"), [&json!("b")]);
        assert_eq!(select(&v, "m[*].c"), [&json!("a"), &json!("b")]);
        assert_eq!(select(&v, "m[5].c"), Vec::<&Value>::new());
        assert_eq!(select(&v, "m[-9].c"), Vec::<&Value>::new());
        assert_eq!(select(&v, "m[x"), Vec::<&Value>::new());
        assert!(holds(&v, "m[1].n=3"));
        assert!(holds(&v, "done=true"));
        assert_eq!(sum(&v, &["m[*].n".into()]), Some(3));
        assert_eq!(sum(&v, &["nope".into()]), None);
    }
}
