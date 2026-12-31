//! Asking other relays, for those who are followed there (13 §4.1): see
//! [`super::follows`].

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ankh::json::Value;
use ankh::kind::Kind;
use ankh::query::Limits;
use ankh::uri::INFO_PATH;
use ankh::{cid, query_url, uri};
use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;

use super::internet::{Ask, Talk, Told};

/// The largest answer that's read, but for a stream, which has no end.
const MAX_ANSWER: usize = 64 << 20;
/// The longest message of a stream.
const MAX_MESSAGE: usize = 16 << 20;
/// Relays send something every 30 seconds on a stream (08 §10), so one that's
/// silent for so long is gone.
const SILENT: Duration = Duration::from_secs(90);

/// Why a relay didn't answer as asked.
#[derive(Debug)]
pub enum Fault {
    /// It may later, and after so many seconds if it said when.
    Passing { why: String, wait: Option<i64> },
    /// It won't, however often it's asked.
    Lasting(String),
}

impl Fault {
    pub fn passing(why: impl std::fmt::Display) -> Fault {
        Fault::Passing {
            why: why.to_string(),
            wait: None,
        }
    }

    fn of_code(code: &str, message: String, wait: Option<i64>) -> Fault {
        match code {
            "rate-limited" | "unavailable" | "failed" => Fault::Passing { why: message, wait },
            _ => Fault::Lasting(message),
        }
    }

    /// From an answer that refuses (07 §1.6), if it's one.
    fn of_answer(answer: &Value, wait: Option<i64>) -> Option<Fault> {
        let error = answer.get("error")?;
        let code = error.get("code")?.as_str()?;
        let message = error.get("message").and_then(Value::as_str).unwrap_or("");
        Some(Fault::of_code(code, format!("{code}: {message}"), wait))
    }
}

impl From<ankh::Error> for Fault {
    /// What it answered makes no sense.
    fn from(e: ankh::Error) -> Fault {
        Fault::Lasting(e.message)
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let (Fault::Passing { why, .. } | Fault::Lasting(why)) = self;
        f.write_str(why)
    }
}

type Answered<T> = Result<T, Fault>;

/// What a relay says of itself, as far as asking it goes (10 §1).
#[derive(Debug, Clone, PartialEq)]
pub struct Info {
    /// What the paths of its endpoints come after.
    base: String,
    pub max_limit: usize,
    pub max_subscriptions: usize,
    pub max_values: usize,
}

impl Info {
    /// What every relay does (10 §1.2).
    const LIMIT: i64 = 100;
    const SUBSCRIPTIONS: i64 = 20;

    fn read(url: &str, info: &Value) -> Answered<Info> {
        let path = info.get("path").and_then(Value::as_str);
        let path = path
            .filter(|p| uri::is_base_path(p))
            .ok_or_else(|| Fault::Lasting("it doesn't say where its endpoints are".into()))?;
        let limit = |name: &str, least: i64| {
            let given = info.get("limits").and_then(|l| l.get(name)?.as_integer());
            given.unwrap_or(least).max(least) as usize
        };
        Ok(Info {
            base: format!("{}{path}", url.trim_end_matches('/')),
            max_limit: limit("maxLimit", Info::LIMIT),
            max_subscriptions: limit("maxSubscriptions", Info::SUBSCRIPTIONS),
            max_values: limit("maxQueryValues", Limits::default().query_values as i64),
        })
    }
}

/// Another relay, by its URL.
pub struct Client {
    url: String,
    talk: Talk,
    info: Mutex<Option<Arc<Info>>>,
}

impl Client {
    pub fn new(url: String, talk: Talk) -> Client {
        Client {
            url,
            talk,
            info: Mutex::default(),
        }
    }

    /// What it said of itself when it was last asked.
    pub fn known(&self) -> Option<Arc<Info>> {
        self.info.lock().expect("unpoisoned").clone()
    }

    /// Ask it anew what it says of itself, before the next request: it may
    /// have changed.
    pub fn forget(&self) {
        *self.info.lock().expect("unpoisoned") = None;
    }

    pub async fn info(&self) -> Answered<Arc<Info>> {
        if let Some(info) = self.known() {
            return Ok(info);
        }
        let ask = Ask {
            url: format!("{}{INFO_PATH}", self.url.trim_end_matches('/')),
            accept: "application/json",
            post: None,
        };
        let said = json(&self.ask(ask).await?)?;
        let info = Arc::new(Info::read(&self.url, &said)?);
        *self.info.lock().expect("unpoisoned") = Some(info.clone());
        Ok(info)
    }

    /// Ask, and refuse an answer that isn't one.
    async fn open(&self, ask: Ask) -> Answered<Told> {
        let mut told = (self.talk)(ask).await.map_err(Fault::passing)?;
        if told.status == 200 {
            return Ok(told);
        }
        let (status, wait) = (told.status, told.retry_after);
        let said = read(&mut told.body).await.ok().and_then(|b| json(&b).ok());
        if let Some(fault) = said.and_then(|said| Fault::of_answer(&said, wait)) {
            return Err(fault);
        }
        // Not an answer of the relay's, so it may be down, or have moved.
        self.forget();
        Err(Fault::Passing {
            why: format!("it answered {status}"),
            wait,
        })
    }

    async fn ask(&self, ask: Ask) -> Answered<Bytes> {
        read(&mut self.open(ask).await?.body).await
    }

    /// A query's request: in the URL, if it fits there (08 §1).
    async fn request(
        &self,
        path: &str,
        query: &Value,
        after: Option<&str>,
        accept: &'static str,
    ) -> Answered<Ask> {
        let info = self.info().await?;
        let target = query_url::target(path, query, after);
        let (target, post) = if target.len() <= query_url::MAX_TARGET {
            (target, None)
        } else {
            let after = after.map_or(String::new(), |after| format!("?after={after}"));
            (format!("{path}{after}"), Some(query.canonical()))
        };
        Ok(Ask {
            url: format!("{}{target}", info.base),
            accept,
            post,
        })
    }

    /// A page of what a query finds (08 §5).
    pub async fn page(&self, query: &Value, after: Option<&str>) -> Answered<Value> {
        let ask = self
            .request("/query", query, after, "application/json")
            .await?;
        json(&self.ask(ask).await?)
    }

    /// All of the records that a query finds, unless there are more pages
    /// than that takes.
    pub async fn records(&self, query: &Value) -> Answered<Vec<Value>> {
        const PAGES: usize = 100;
        let (mut out, mut after) = (Vec::new(), None);
        for _ in 0..PAGES {
            let Value::Object(mut page) = self.page(query, after.as_deref()).await? else {
                break;
            };
            if let Some(Value::Array(records)) = page.remove("records") {
                out.extend(records);
            }
            after = match page.get("next").and_then(Value::as_str) {
                Some(next) => Some(query_url::cursor(next)?),
                None => break,
            };
        }
        Ok(out)
    }

    /// A count (08 §11).
    pub async fn count(&self, query: &Value) -> Answered<Value> {
        let ask = self
            .request("/count", query, None, "application/json")
            .await?;
        json(&self.ask(ask).await?)
    }

    /// The definition of a kind (07 §4.1), checked against the kind.
    pub async fn kind(&self, id: &str) -> Answered<Arc<Kind>> {
        let ask = Ask {
            url: format!("{}/files/{id}", self.info().await?.base),
            accept: "application/json",
            post: None,
        };
        let bytes = self.ask(ask).await?;
        if cid::of_bytes(&bytes) != id {
            return Err(Fault::Lasting("it answered with another file".into()));
        }
        Ok(Arc::new(Kind::parse(&json(&bytes)?)?))
    }

    /// Follow a query (08 §10).
    pub async fn follow(&self, query: &Value) -> Answered<Events> {
        let ask = self
            .request("/query", query, None, "text/event-stream")
            .await?;
        Ok(Events {
            body: self.open(ask).await?.body,
            buffer: Vec::new(),
            read: 0,
            name: String::new(),
            data: String::new(),
        })
    }
}

async fn read(body: &mut BoxStream<'static, anyhow::Result<Bytes>>) -> Answered<Bytes> {
    let mut out = Vec::new();
    while let Some(chunk) = next(body).await? {
        if out.len() + chunk.len() > MAX_ANSWER {
            return Err(Fault::Lasting("it answered with too much".into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out.into())
}

async fn next(body: &mut BoxStream<'static, anyhow::Result<Bytes>>) -> Answered<Option<Bytes>> {
    match tokio::time::timeout(SILENT, body.next()).await {
        Ok(chunk) => chunk.transpose().map_err(Fault::passing),
        Err(_) => Err(Fault::passing("nothing came")),
    }
}

fn json(bytes: &[u8]) -> Answered<Value> {
    let text = std::str::from_utf8(bytes).map_err(|e| Fault::Lasting(e.to_string()))?;
    Ok(Value::parse(text)?)
}

/// What a stream sends.
#[derive(Debug, PartialEq)]
pub enum Event {
    Record(Value),
    /// All that was stored has been sent.
    Live,
    /// Of no use here, or no JSON.
    Other,
}

/// A stream's events, as they come.
pub struct Events {
    body: BoxStream<'static, anyhow::Result<Bytes>>,
    buffer: Vec<u8>,
    /// Up to where the buffer was read.
    read: usize,
    name: String,
    data: String,
}

impl Events {
    /// The next, or nothing once it has ended, which is no reason not to open
    /// it again.
    pub async fn next(&mut self) -> Answered<Option<Event>> {
        loop {
            while let Some(line) = self.line() {
                if let Some(event) = self.take(&line)? {
                    return Ok(Some(event));
                }
            }
            self.buffer.drain(..std::mem::take(&mut self.read));
            if self.buffer.len() + self.data.len() > MAX_MESSAGE {
                return Err(Fault::Lasting("it sent a message without an end".into()));
            }
            match next(&mut self.body).await? {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return Ok(None),
            }
        }
    }

    fn line(&mut self) -> Option<String> {
        let rest = &self.buffer[self.read..];
        let end = rest.iter().position(|b| *b == b'\n')?;
        let line = rest[..end].strip_suffix(b"\r").unwrap_or(&rest[..end]);
        let line = String::from_utf8_lossy(line).into_owned();
        self.read += end + 1;
        Some(line)
    }

    fn take(&mut self, line: &str) -> Answered<Option<Event>> {
        if !line.is_empty() {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => value.clone_into(&mut self.name),
                "data" if self.data.is_empty() => value.clone_into(&mut self.data),
                "data" => {
                    self.data.push('\n');
                    self.data.push_str(value);
                }
                _ => {}
            }
            return Ok(None);
        }
        let (name, data) = (
            std::mem::take(&mut self.name),
            std::mem::take(&mut self.data),
        );
        Ok(match &name[..] {
            // A comment, to say that it's there.
            "" => None,
            "record" => Some(Value::parse(&data).map_or(Event::Other, Event::Record)),
            "live" => Some(Event::Live),
            "closed" => {
                let why = Value::parse(&data).ok();
                let fault = why.and_then(|why| Fault::of_answer(&why, None));
                return Err(fault.unwrap_or_else(|| Fault::passing("it ended the stream")));
            }
            _ => Some(Event::Other),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_events_however_they_are_cut() {
        let text = "event: record\r\ndata: {\"a\":1}\r\n\r\n: still here\n\nevent: live\ndata: {}\n\nevent: record\ndata: {\ndata: }\n\nevent: record\ndata: no\n\nevent: closed\ndata: {\"error\":{\"code\":\"rate-limited\",\"message\":\"x\"}}\n\n";
        for size in [1, 7, 1_000] {
            let chunks: Vec<_> = text
                .as_bytes()
                .chunks(size)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            let mut events = Events {
                body: futures_util::stream::iter(chunks).boxed(),
                buffer: Vec::new(),
                read: 0,
                name: String::new(),
                data: String::new(),
            };
            let mut next = async || events.next().await;
            let one = Value::parse(r#"{"a":1}"#).unwrap();
            assert_eq!(next().await.unwrap(), Some(Event::Record(one)));
            assert_eq!(next().await.unwrap(), Some(Event::Live));
            let none = Value::parse("{}").unwrap();
            assert_eq!(next().await.unwrap(), Some(Event::Record(none)));
            assert_eq!(next().await.unwrap(), Some(Event::Other));
            assert!(matches!(next().await, Err(Fault::Passing { .. })));
            assert_eq!(next().await.unwrap(), None);
        }
    }
}
