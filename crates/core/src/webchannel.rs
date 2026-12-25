//! Reads Google's WebChannel, which the Gemini app talks over. Questions are
//! form fields of short requests, answers arrive in pieces over one long
//! request, and both are JSON, or protobuf in base64. Which fields mean what
//! is in the catalog, see [`ChannelSpec`](crate::catalog::ChannelSpec).

use crate::{catalog::ChannelSpec, parse::path::select};
use base64::{
    Engine,
    alphabet::STANDARD,
    engine::{DecodePaddingMode::Indifferent, GeneralPurpose, GeneralPurposeConfig},
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(Indifferent),
);

pub type Names = BTreeMap<String, String>;

/// The messages in the form that one request sends.
pub fn sent(form: &[u8], names: &Names) -> Vec<Map<String, Value>> {
    url::form_urlencoded::parse(form)
        .filter(|(key, _)| key.starts_with("req") && key.ends_with("___data__"))
        .filter_map(|(_, value)| {
            if value.starts_with('{') {
                json(&serde_json::from_str(&value).ok()?, names)
            } else {
                protobuf(&value, names)
            }
        })
        .collect()
}

/// A question and its whole answer, from a complete request and response.
pub fn exchange(form: &str, answer: &str, spec: &ChannelSpec) -> Option<(String, String)> {
    let question = sent(form.as_bytes(), &spec.sent).pop()?;
    let mut whole = Map::new();
    for message in Reader::default().feed(answer.as_bytes(), &spec.received, answer.len()) {
        whole.extend(message);
    }
    Some((
        Value::Object(question).to_string(),
        Value::Object(whole).to_string(),
    ))
}

/// Puts the pieces of the long answer back together.
#[derive(Default)]
pub struct Reader {
    waiting: Vec<u8>,
    broken: bool,
}

impl Reader {
    /// Returns the messages that this piece completes. Each is announced by
    /// its length: `25\n[[5,["Et0hCAM62CEK1SEI"]]]`.
    pub fn feed(&mut self, piece: &[u8], names: &Names, limit: usize) -> Vec<Map<String, Value>> {
        let mut found = Vec::new();
        if self.broken {
            return found;
        }
        self.waiting.extend_from_slice(piece);
        loop {
            let Some(line) = self.waiting.iter().position(|b| *b == b'\n') else {
                self.broken = self.waiting.len() > 20;
                break;
            };
            let length = std::str::from_utf8(&self.waiting[..line]);
            let length = length.ok().and_then(|l| l.trim().parse::<usize>().ok());
            let Some(length) = length.filter(|l| *l <= limit) else {
                self.broken = true;
                break;
            };
            let Some(length) = in_bytes(&self.waiting[line + 1..], length) else {
                break;
            };
            let chunk = &self.waiting[line + 1..line + 1 + length];
            let arrays = serde_json::from_slice::<Vec<(u64, Value)>>(chunk).unwrap_or_default();
            for (_, payload) in &arrays {
                found.extend(match payload.get(0) {
                    Some(Value::String(encoded)) => protobuf(encoded, names),
                    Some(object) => json(object, names),
                    None => None,
                });
            }
            self.waiting.drain(..line + 1 + length);
        }
        if self.broken {
            self.waiting = Vec::new();
        }
        found
    }
}

/// Lengths count what JavaScript calls characters: UTF-16 units. `None` if
/// there are fewer yet.
fn in_bytes(text: &[u8], mut units: usize) -> Option<usize> {
    if text.len() < units {
        return None;
    }
    let mut at = 0;
    while units > 0 {
        let (bytes, counts) = match text.get(at)? {
            0..0x80 => (1, 1),
            0x80..0xe0 => (2, 1),
            0xe0..0xf0 => (3, 1),
            0xf0.. => (4, 2),
        };
        at += bytes;
        units = units.saturating_sub(counts);
    }
    (at <= text.len()).then_some(at)
}

/// The named fields of one message, or `None` if it has none of them.
fn json(message: &Value, names: &Names) -> Option<Map<String, Value>> {
    let found = names
        .iter()
        .filter_map(|(name, path)| Some((name.clone(), inside(message, path)?)));
    let out: Map<_, _> = found.collect();
    (!out.is_empty()).then_some(out)
}

/// `|` stands for JSON inside a string: `event.payloadJson|data.text`.
fn inside(message: &Value, path: &str) -> Option<Value> {
    let (path, inner) = match path.split_once('|') {
        Some((path, inner)) => (path, Some(inner)),
        None => (path, None),
    };
    let found = *select(message, path).first()?;
    match inner {
        Some(inner) => inside(&serde_json::from_str(found.as_str()?).ok()?, inner),
        None => Some(found.clone()),
    }
}

/// The same for protobuf, where a path is made of field numbers.
fn protobuf(encoded: &str, names: &Names) -> Option<Map<String, Value>> {
    let bytes = BASE64.decode(encoded.replace('-', "+").replace('_', "/"));
    let bytes = bytes.ok()?;
    let mut out = Map::new();
    for (name, path) in names {
        let path: Option<Vec<u64>> = path.split('.').map(|n| n.parse().ok()).collect();
        let mut found = Vec::new();
        collect(&bytes, &path?, &mut found);
        let text: String = found
            .iter()
            .filter_map(|f| match f {
                Field::Bytes(b) => std::str::from_utf8(b).ok(),
                Field::Number(_) => None,
            })
            .collect();
        match found.last() {
            Some(Field::Number(n)) => out.insert(name.clone(), (*n).into()),
            _ if !text.is_empty() => out.insert(name.clone(), text.into()),
            _ => None,
        };
    }
    (!out.is_empty()).then_some(out)
}

enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

/// Finds every field at `path`, in order.
fn collect<'a>(mut message: &'a [u8], path: &[u64], found: &mut Vec<Field<'a>>) {
    let Some((wanted, inner)) = path.split_first() else {
        return;
    };
    while let Some((number, field)) = next(&mut message) {
        if number != *wanted {
            continue;
        }
        match field {
            Field::Bytes(b) if !inner.is_empty() => collect(b, inner, found),
            field if inner.is_empty() => found.push(field),
            Field::Number(_) | Field::Bytes(_) => {}
        }
    }
}

/// Takes one field off the front. Stops at anything that is not protobuf.
fn next<'a>(rest: &mut &'a [u8]) -> Option<(u64, Field<'a>)> {
    let tag = varint(rest)?;
    let field = match tag & 7 {
        0 => Field::Number(varint(rest)?),
        1 => Field::Bytes(rest.split_off(..8)?),
        2 => {
            let length = usize::try_from(varint(rest)?).ok()?;
            Field::Bytes(rest.split_off(..length)?)
        }
        5 => Field::Bytes(rest.split_off(..4)?),
        _ => return None,
    };
    Some((tag >> 3, field))
}

fn varint(rest: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let byte = *rest.split_off_first()?;
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Catalog, ChannelSpec};
    use serde_json::json;

    fn spec() -> ChannelSpec {
        let mut catalog = Catalog::builtin();
        let parser = catalog.parsers.remove("gemini-channel").unwrap();
        parser.channel.unwrap()
    }

    #[test]
    fn a_question_is_read_from_the_form() {
        // As the browser sent it.
        let form = b"count=1&ofs=1&req0___data__=Eh4IAUoaChhOYW1lIG9uZSByaXZlciBpbiBJdGFseS4=";
        let got = sent(form, &spec().sent);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["prompt"], "Name one river in Italy.");
        // An acknowledgement, and nonsense.
        assert!(sent(b"count=1&ofs=2&req0___data__=IgIIAQ==", &spec().sent).is_empty());
        assert!(sent(b"req0___data__=////////", &spec().sent).is_empty());
        assert!(sent(&[0xff; 40], &spec().sent).is_empty());
    }

    #[test]
    fn json_inside_json_is_read() {
        let mut catalog = Catalog::builtin();
        let parser = catalog.parsers.remove("gemini-graphql").unwrap();
        let spec = parser.channel.unwrap();
        let form = |message: Value| {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("count", "1");
            form.append_pair("req0___data__", &message.to_string());
            form.finish()
        };
        let input = json!({"input": {"request": {"query": {"text": "Name one river."}}}});
        let question = form(json!({"start": {"variablesJson": input.to_string()}}));
        assert_eq!(
            sent(question.as_bytes(), &spec.sent)[0]["prompt"],
            "Name one river."
        );
        let settings = form(json!({"sessionRequest": {"initialRequest": {}}}));
        assert!(sent(settings.as_bytes(), &spec.sent).is_empty());

        let texts = [("Glåma 🏞", "STREAMING"), ("Glåma 🏞 — река", "COMPLETED")];
        let mut wire = String::new();
        for (text, phase) in texts {
            let said = json!({"modelResponses": [{"textResponse": {"text": text}}]});
            let turn = json!({"phase": phase, "conversationId": "c_1", "turn": {"response": said}});
            let event = json!({"data": {"generate": turn}}).to_string();
            let chunk = json!([[3, [{"event": {"payloadJson": event}}]]]).to_string();
            wire += &format!("{}\n{chunk}", chunk.encode_utf16().count());
        }
        for step in [1, 7, wire.len()] {
            let mut reader = Reader::default();
            let pieces = wire.as_bytes().chunks(step);
            let got: Vec<_> = pieces
                .flat_map(|piece| reader.feed(piece, &spec.received, 1 << 20))
                .collect();
            assert_eq!(got.len(), 2, "in steps of {step}");
            for (got, (text, phase)) in got.iter().zip(texts) {
                assert_eq!((&got["text"], &got["done"]), (&text.into(), &phase.into()));
                assert_eq!(got["conversation"], "c_1");
            }
        }
    }

    fn field(number: u64, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for mut n in [number << 3 | 2, value.len() as u64] {
            while n > 0x7f {
                out.push(n as u8 | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
        }
        out.extend(value);
        out
    }

    #[test]
    fn answers_survive_any_split_of_the_bytes() {
        let answer = |text: &str, done: u8| {
            let said = field(5, &field(2, &field(1, text.as_bytes())));
            let ids = field(2, &field(1, b"c_57531b53cdc81892"));
            let inner = field(4, &field(4, &[ids, said].concat()));
            let bytes = field(2, &field(7, &field(1, &[vec![8, done], inner].concat())));
            format!("[[4,[\"{}\"]]]", BASE64.encode(bytes))
        };
        let mut wire = String::from("14\n[[1,[\"noop\"]]]");
        for chunk in [
            answer("По", 0),
            answer("По — река.", 0),
            answer("По — река.", 1),
        ] {
            wire += &format!("{}\n{chunk}", chunk.len());
        }
        for step in [1, 7, wire.len()] {
            let mut reader = Reader::default();
            let got: Vec<_> = wire
                .as_bytes()
                .chunks(step)
                .flat_map(|piece| reader.feed(piece, &spec().received, 1 << 20))
                .collect();
            assert_eq!(got.len(), 3, "in steps of {step}");
            assert_eq!(got[0]["text"], "По");
            assert_eq!(got[2]["text"], "По — река.");
            assert_eq!(got[2]["conversation"], "c_57531b53cdc81892");
            assert_eq!((&got[1]["done"], &got[2]["done"]), (&0.into(), &1.into()));
        }
        let mut reader = Reader::default();
        assert!(
            reader
                .feed(b"<!DOCTYPE html>\n", &spec().received, 100)
                .is_empty()
        );
        assert!(reader.broken);
    }
}
