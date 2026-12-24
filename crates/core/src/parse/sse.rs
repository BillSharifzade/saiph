//! Server-sent events, as every major chat API streams its answers.

pub struct Event<'a> {
    pub name: Option<&'a str>,
    pub data: String,
}

/// Splits a stream body into events. Tolerates CRLF and a missing final
/// blank line, which is what a disconnected client leaves behind.
pub fn events(body: &str) -> Vec<Event<'_>> {
    let mut out = Vec::new();
    let mut name = None;
    let mut data: Option<String> = None;
    for line in body.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if let Some(data) = data.take() {
                out.push(Event { name, data });
            }
            name = None;
        } else if let Some(rest) = line.strip_prefix("data:") {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            match &mut data {
                Some(d) => {
                    d.push('\n');
                    d.push_str(rest);
                }
                None => data = Some(rest.to_owned()),
            }
        } else if let Some(rest) = line.strip_prefix("event:") {
            name = Some(rest.trim());
        }
    }
    out
}

pub fn looks_like(body: &str) -> bool {
    body.lines().find(|l| !l.is_empty()).is_some_and(|l| {
        ["data:", "event:", ":", "id:", "retry:"]
            .iter()
            .any(|p| l.starts_with(p))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_events_and_joins_multiline_data() {
        let body =
            "event: a\r\ndata: {\"x\":1}\r\n\r\n: ping\n\ndata: one\ndata: two\n\ndata: [DONE]";
        let e = events(body);
        assert_eq!(e.len(), 3);
        assert_eq!((e[0].name, e[0].data.as_str()), (Some("a"), "{\"x\":1}"));
        assert_eq!((e[1].name, e[1].data.as_str()), (None, "one\ntwo"));
        assert_eq!(e[2].data, "[DONE]");
    }
}
