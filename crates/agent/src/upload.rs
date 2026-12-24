//! Describes uploaded files. Their contents are inspected here and dropped.

use saiph_core::{classify, crypto::sha256_hex, model::FileMeta, redact};

const INSPECT_MAX: usize = 1024 * 1024;

/// `complete` is false when the body was cut at the capture limit, in which
/// case neither size nor hash would be true.
pub fn describe(content_type: &str, body: &[u8], complete: bool) -> Vec<FileMeta> {
    match boundary(content_type) {
        Some(b) => multipart(&b, body, complete),
        None if body.is_empty() => vec![],
        None => vec![file(None, Some(content_type), body, complete)],
    }
}

fn boundary(content_type: &str) -> Option<String> {
    if !content_type.to_ascii_lowercase().starts_with("multipart/") {
        return None;
    }
    parameter(content_type, "boundary")
}

fn parameter(header: &str, name: &str) -> Option<String> {
    header.split(';').skip(1).find_map(|p| {
        let (key, value) = p.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().trim_matches('"').to_owned())
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn multipart(boundary: &str, body: &[u8], complete: bool) -> Vec<FileMeta> {
    let delimiter = format!("--{boundary}").into_bytes();
    let mut out = Vec::new();
    let mut rest = match find(body, &delimiter) {
        Some(at) => &body[at + delimiter.len()..],
        None => return out,
    };
    while !rest.starts_with(b"--") {
        let (part, next, whole) = match find(rest, &delimiter) {
            Some(at) => (&rest[..at], Some(&rest[at + delimiter.len()..]), true),
            None => (rest, None, complete),
        };
        if let Some(split) = find(part, b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&part[..split]).into_owned();
            let content = &part[split + 4..];
            let content = content.strip_suffix(b"\r\n").unwrap_or(content);
            let header = |name: &str| {
                headers.lines().find_map(|l| {
                    let (key, value) = l.split_once(':')?;
                    key.trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_owned())
                })
            };
            let name = header("content-disposition").and_then(|d| parameter(&d, "filename"));
            if name.is_some() {
                let media = header("content-type");
                out.push(file(name, media.as_deref(), content, whole));
            }
        }
        match next {
            Some(n) => rest = n,
            None => break,
        }
    }
    out
}

fn file(name: Option<String>, media_type: Option<&str>, body: &[u8], whole: bool) -> FileMeta {
    let sample = &body[..body.len().min(INSPECT_MAX)];
    let text = match std::str::from_utf8(sample) {
        Ok(s) => Some(s),
        // The sample may end in the middle of a character.
        Err(e) if e.valid_up_to() + 4 > sample.len() => {
            std::str::from_utf8(&sample[..e.valid_up_to()]).ok()
        }
        Err(_) => None,
    };
    FileMeta {
        classification: Some(classify::file_kind(name.as_deref(), text).to_owned()),
        findings: text
            .map(|t| redact::findings([redact::text(t).as_str()]))
            .unwrap_or_default(),
        name: name.map(|n| redact::text(&n)),
        media_type: media_type.map(|m| m.split(';').next().unwrap_or(m).trim().to_owned()),
        size: whole.then_some(body.len() as u64),
        sha256: whole.then(|| sha256_hex(body)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_files_are_described_not_kept() {
        let body = b"--XX\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nassistants\r\n\
            --XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"clients.csv\"\r\nContent-Type: text/csv\r\n\r\nname,mail\nA,a@b.com\nB,b@c.org\r\n--XX--\r\n";
        let files = describe("multipart/form-data; boundary=XX", body, true);
        assert_eq!(files.len(), 1);
        let f = &files[0];
        assert_eq!(f.name.as_deref(), Some("clients.csv"));
        assert_eq!(f.classification.as_deref(), Some("spreadsheet"));
        assert_eq!(f.size, Some(29));
        assert_eq!(
            (f.findings[0].rule.as_str(), f.findings[0].count),
            ("PII:email", 2)
        );
        assert!(!serde_json::to_string(f).unwrap().contains("a@b.com"));
    }

    #[test]
    fn a_cut_upload_claims_no_size_or_hash() {
        let files = describe("application/pdf", b"%PDF-1.7 \xff\xfe", false);
        assert_eq!((files[0].size, files[0].sha256.as_ref()), (None, None));
        let body = b"--X\r\nContent-Disposition: form-data; filename=\"a.rs\"\r\n\r\nfn ma";
        let files = describe("multipart/form-data; boundary=\"X\"", body, false);
        assert_eq!(files[0].size, None);
        assert_eq!(files[0].classification.as_deref(), Some("source_code"));
    }
}
