//! `/files` (14): reading, uploading, keeping, listing and deleting them.

use std::collections::HashSet;
use std::io::SeekFrom;
use std::ops::Range;

use ankh::files::{self as rules, Keep, said_type, takes};
use axum::body::BodyDataStream;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::*;
use crate::ankh::files::{Kept, path_of};

/// A request to keep files, which names up to 1,000.
const MAX_KEEP_BYTES: usize = 512 * 1024;
/// Files listed at once.
const PAGE: usize = 100;
/// How long what's left of an upload is read for once it's refused.
const CUT_OFF: Duration = Duration::from_secs(2);
/// What's read of a file at once.
const CHUNK: usize = 64 * 1024;

fn no_store(answer: Answer) -> Answer {
    answer.with(header::CACHE_CONTROL, "no-store")
}

fn other_body() -> Refused {
    refuse("auth-required", "the token is for another body").into()
}

/// The headers that every answer with a file has (14 §2).
fn file_headers(etag: &str, content_type: &str) -> Answered<HeaderMap> {
    let mut headers = HeaderMap::new();
    cors(&mut headers);
    for (name, value) in [
        (header::CONTENT_TYPE, content_type),
        (header::ETAG, etag),
        (header::ACCEPT_RANGES, "bytes"),
        (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CONTENT_SECURITY_POLICY, "sandbox"),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "cross-origin",
        ),
    ] {
        headers.insert(
            name,
            HeaderValue::from_str(value).map_err(anyhow::Error::from)?,
        );
    }
    Ok(headers)
}

fn builder(status: StatusCode, headers: HeaderMap) -> axum::http::response::Builder {
    let mut out = Response::builder().status(status);
    *out.headers_mut().expect("nothing was wrong yet") = headers;
    out
}

/// The part of a file that's asked for, if it's not the whole, with what
/// that adds to the headers.
fn part(
    head: &Head,
    etag: &str,
    size: usize,
    headers: &mut HeaderMap,
) -> Answered<Option<Range<usize>>> {
    let asked = head.text(header::RANGE).filter(|_| {
        head.method == Method::GET && head.text(header::IF_RANGE).is_none_or(|r| r == etag)
    });
    let Some(range) = asked.and_then(|r| range_of(r, size)) else {
        return Ok(None);
    };
    if range.is_empty() {
        let refused = Refused::http(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "the file has no such range",
        );
        return Err(refused.with(header::CONTENT_RANGE, format!("bytes */{size}")));
    }
    let said = format!("bytes {}-{}/{size}", range.start, range.end - 1);
    headers.insert(
        header::CONTENT_RANGE,
        HeaderValue::from_str(&said).map_err(anyhow::Error::from)?,
    );
    Ok(Some(range))
}

/// The bytes of a file, from where it's at.
fn bytes_of(file: tokio::fs::File, len: usize) -> Body {
    Body::from_stream(futures_util::stream::try_unfold(
        (file, len),
        |(mut file, left)| async move {
            if left == 0 {
                return Ok(None);
            }
            let mut buffer = bytes::BytesMut::with_capacity(left.min(CHUNK));
            let read = (&mut file)
                .take(left.min(CHUNK) as u64)
                .read_buf(&mut buffer)
                .await?;
            if read == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
            Ok(Some((buffer.freeze(), (file, left - read))))
        },
    ))
}

impl Ankh {
    fn files(&self) -> Result<&Arc<Files>> {
        self.files
            .as_ref()
            .ok_or_else(|| refuse("unsupported", "this relay stores no files"))
    }

    /// `/files` and what's under it, but for reading.
    pub(super) async fn file_request(
        &self,
        head: &Head,
        body: Body,
        cid: Option<&str>,
    ) -> Answered<Answer> {
        let files = self.files()?;
        match cid {
            None if head.method == Method::POST => self.keep_files(files, head, body).await,
            None => self.list_files(files, head).await,
            Some(cid) => {
                head.no_search()?;
                rules::check_cid(cid)?;
                if head.method == Method::PUT {
                    let mut body = body.into_data_stream();
                    let answer = self.upload(files, head, &mut body, cid).await;
                    if answer.is_err() {
                        // A connection that's closed with the rest unread
                        // loses the answer on its way.
                        tokio::spawn(tokio::time::timeout(CUT_OFF, async move {
                            while let Some(Ok(_)) = body.next().await {}
                        }));
                    }
                    return answer;
                }
                let viewer = self.someone(head, Operation::FileDelete).await?;
                let cid = cid.to_owned();
                let released = self
                    .store
                    .write(move |w| w.release_file(&viewer.identity, &cid))
                    .await?;
                if !released {
                    return Err(refuse("not-found", "the file isn't kept for this identity").into());
                }
                Ok(no_store(Answer {
                    status: StatusCode::NO_CONTENT,
                    body: None,
                    schema: None,
                    headers: Vec::new(),
                }))
            }
        }
    }

    /// `GET /files/<cid>` (14 §2): the definition that a kind is the CID of
    /// (07 §4.1), or a file.
    pub(super) async fn read_file(&self, head: &Head, name: &str) -> Answered<Response<Body>> {
        head.no_search()?;
        let (cid, listed) = rules::read_name(name)?;
        let etag = format!("\"{cid}\"");
        if let Some(kind) = self.store.kind(cid) {
            return self.definition(head, &etag, kind.canonical().as_bytes());
        }
        let missing = || {
            Refused::from(refuse("not-found", "this relay doesn't have the file"))
                .with(header::CACHE_CONTROL, "public, max-age=5")
        };
        if self.files.is_none() {
            return Err(missing());
        }
        let found = self.store.read(|view| view.file_to_read(cid))?;
        let found = found.ok_or_else(missing)?;
        let mut headers = file_headers(&etag, listed.unwrap_or(&found.media_type))?;
        if matches_etag(head, &etag) {
            return Ok(builder(StatusCode::NOT_MODIFIED, headers)
                .body(Body::empty())
                .map_err(anyhow::Error::from)?);
        }
        let size = usize::try_from(found.size).map_err(anyhow::Error::from)?;
        let part = part(head, &etag, size, &mut headers)?;
        let status = match part {
            Some(_) => StatusCode::PARTIAL_CONTENT,
            None => StatusCode::OK,
        };
        let range = part.unwrap_or(0..size);
        headers.insert(header::CONTENT_LENGTH, range.len().into());
        // One that a machine lost as it stopped isn't there, whatever the
        // store says.
        let mut file = match tokio::fs::File::open(path_of(&self.store.files, cid)).await {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Err(missing()),
            Err(err) => return Err(anyhow::Error::from(err).into()),
        };
        let body = if head.method == Method::HEAD || range.is_empty() {
            Body::empty()
        } else {
            if range.start > 0 {
                file.seek(SeekFrom::Start(range.start as u64))
                    .await
                    .map_err(anyhow::Error::from)?;
            }
            bytes_of(file, range.len())
        };
        Ok(builder(status, headers)
            .body(body)
            .map_err(anyhow::Error::from)?)
    }

    fn definition(&self, head: &Head, etag: &str, body: &[u8]) -> Answered<Response<Body>> {
        let mut headers = file_headers(etag, "application/json")?;
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        if matches_etag(head, etag) {
            return Ok(builder(StatusCode::NOT_MODIFIED, headers)
                .body(Body::empty())
                .map_err(anyhow::Error::from)?);
        }
        if let Some(range) = part(head, etag, body.len(), &mut headers)? {
            let out = builder(StatusCode::PARTIAL_CONTENT, headers);
            return finish_body(head, out, body[range].to_vec(), None);
        }
        headers.insert(
            header::LINK,
            HeaderValue::from_str(&self.link("definition")).map_err(anyhow::Error::from)?,
        );
        let (body, encoding) = encode(body.to_vec(), Encoding::accepted(&head.headers));
        if encoding.is_some() {
            // These bytes aren't the file's, so a range can't go on from them.
            headers.insert(
                header::ETAG,
                HeaderValue::from_str(&format!("W/{etag}")).map_err(anyhow::Error::from)?,
            );
        }
        finish_body(head, builder(StatusCode::OK, headers), body, encoding)
    }

    /// Who may upload (14 §7). Whoever may no longer can still list and
    /// delete what they did.
    async fn uploader(&self, files: &Files, head: &Head) -> Answered<Viewer> {
        let viewer = self.someone(head, Operation::FileUpload).await?;
        let authors = files.settings.authors.as_ref();
        if authors.is_some_and(|a| !a.contains(&viewer.identity)) {
            return Err(refuse("restricted", "this relay lets only some upload files").into());
        }
        Ok(viewer)
    }

    /// `PUT /files/<cid>` (14 §3).
    async fn upload(
        &self,
        files: &Arc<Files>,
        head: &Head,
        body: &mut BodyDataStream,
        cid: &str,
    ) -> Answered<Answer> {
        let start = Instant::now();
        let viewer = self.uploader(files, head).await?;
        if head.headers.contains_key(header::CONTENT_ENCODING) {
            return Err(Refused::http(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "a file is sent as it is, without Content-Encoding",
            ));
        }
        // A token for an empty body may be for the empty file, which is seen
        // once it's here.
        if !viewer.token.is_of_cid(Some(cid)) && !viewer.token.is_of_cid(None) {
            return Err(other_body());
        }
        let said = said_type(head.text(header::CONTENT_TYPE));
        let types = files.settings.types.as_ref();
        if types.is_some_and(|types| !takes(types, &said)) {
            return Err(refuse("refused", format!("this relay doesn't take {said}")).into());
        }
        let length: u64 = head
            .text(header::CONTENT_LENGTH)
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let identity = viewer.identity.clone();
        let mut room = files.reserve(&identity, length);
        self.store.read(|view| {
            view.refuses_file(&identity, cid, length, room.others(), &files.settings)
        })?;
        let got = files
            .receive(body, files.settings.max_bytes, Some(&mut room))
            .await?;
        if !viewer.token.is_of_cid((got.size > 0).then_some(cid)) {
            return Err(other_body());
        }
        if got.cid != cid {
            return Err(refuse("invalid", "the body isn't what the CID names").into());
        }
        let (by, keeper) = (vec![(identity, room.others())], files.clone());
        let (told, added) = self
            .store
            .write(move |w| w.take_file(&got, &by, &keeper.settings))
            .await?;
        METRICS.ankh_files.since(start);
        let answer = |status| no_store(Answer::new(status, told, "file"));
        Ok(if added {
            answer(StatusCode::CREATED).with(
                header::LOCATION,
                rules::url_at(&self.settings.url, cid, None),
            )
        } else {
            answer(StatusCode::OK)
        })
    }

    /// `POST /files` (14 §4).
    async fn keep_files(&self, files: &Arc<Files>, head: &Head, body: Body) -> Answered<Answer> {
        head.no_search()?;
        let viewer = self.uploader(files, head).await?;
        let body = self
            .read_json(head, body, MAX_KEEP_BYTES, Some(&viewer), true)
            .await?;
        let Keep { files: asked, from } = Keep::parse(&body)?;
        let identity = viewer.identity;
        let fetching: HashSet<String> = asked
            .iter()
            .filter(|f| files.is_fetching(&identity, &f.cid))
            .map(|f| f.cid.clone())
            .collect();
        let (by, these, keeper) = (identity.clone(), asked.clone(), files.clone());
        let (coming, fetches) = (
            files.coming(&identity),
            files.settings.fetch && !from.is_empty(),
        );
        let kept = self
            .store
            .write(move |w| w.keep_files(&by, &these, &fetching, coming, fetches, &keeper.settings))
            .await?;
        let from = Arc::new(from);
        let states = asked.iter().zip(kept).map(|(file, kept)| {
            let state = match kept {
                Kept::Yes => "kept",
                Kept::Lacks if files.fetch(&identity, file, &from) => "fetching",
                Kept::Lacks => "missing",
                Kept::No(_) => "refused",
            };
            let mut out = object([("cid", file.cid.clone().into()), ("state", state.into())]);
            if let Kept::No(code) = kept {
                out.insert("error".into(), object([("code", code.into())]).into());
            }
            out.into()
        });
        let states = object([("files", Value::Array(states.collect()))]);
        Ok(no_store(Answer::new(StatusCode::OK, states.into(), "kept")))
    }

    /// `GET /files` (14 §5).
    async fn list_files(&self, files: &Files, head: &Head) -> Answered<Answer> {
        let viewer = self.someone(head, Operation::FileList).await?;
        let after = match head.search.as_deref() {
            None => None,
            Some(search) => Some(
                search
                    .strip_prefix("after=")
                    .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|n| n.parse().ok())
                    .ok_or_else(|| {
                        refuse(
                            "invalid",
                            "a list takes only after in its URL, as next gave it",
                        )
                    })?,
            ),
        };
        let quota = files.settings.quota;
        let list = self
            .reading(move |store| {
                store.read(|view| view.file_list(&viewer.identity, after, PAGE, quota))
            })
            .await?;
        Ok(no_store(Answer::new(StatusCode::OK, list, "file-list")))
    }
}

/// What `/info` says of files (14 §7).
pub(super) fn info(settings: &crate::ankh::files::Settings) -> Value {
    let mut out = object([("maxBytes", Value::Integer(settings.max_bytes as i64))]);
    if let Some(types) = &settings.types {
        let types = types.iter().map(|t| t.clone().into()).collect();
        out.insert("types".into(), Value::Array(types));
    }
    if settings.authors.is_some() {
        out.insert("restricted".into(), Value::Bool(true));
    }
    out.into()
}
