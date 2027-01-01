//! Kinds and their definitions (03).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, LazyLock};

use crate::json::{self, MAX_INTEGER, Object, Value};
use crate::key::{Algorithm, Identity, Key, NOBODY};
use crate::pattern::Pattern;
use crate::record::Record;
use crate::uri::{self, Address};
use crate::{Error, ciphertext, cid, filter, time};

/// The kind `signing-key` (01 §4).
pub const SIGNING_KEY: &str = "bafkreico4g46vb6ztzacsfy62ayizioz2ehsza367bqdo2newyfsjdwjvu";
/// The kind `encryption-key` (06 §1).
pub const ENCRYPTION_KEY: &str = "bafkreieffoytjruasbrkgxuontsnrdzfl25zhvsggk2ywvljmese7pyhfa";
/// The kind `deletion` (04 §5).
pub const DELETION: &str = "bafkreifu42hxdoiuicxlqbmy4itqp66cr5sd3knryth5lumcslsf3fumkm";
/// The kind `erasure` (04 §5.1).
pub const ERASURE: &str = "bafkreievuc6jv4aacfjdricpepp5qabuhik5lpafqjstnawrpjthxkm45m";
/// The kind `auth` (09 §1).
pub const AUTH: &str = "bafkreid65lhbsidm3w4nbjdim4s4khzsy7oekdy7tw7mrbt4nkfj426mgy";
/// The kind `homes` (13 §1).
pub const HOMES: &str = "bafkreihyo5htzpnslkyg5mnwv2kskpatk75cihczer2k3dohb3r2hhzj3y";

/// The protocol's own kinds (03 §9).
pub fn protocol() -> &'static [Arc<Kind>] {
    static KINDS: LazyLock<Vec<Arc<Kind>>> = LazyLock::new(|| {
        let definitions = Value::parse(include_str!("protocol.json")).expect("it's JSON");
        definitions.as_array().into_iter().flatten().map(|d| Arc::new(Kind::parse(d).expect("they're valid"))).collect()
    });
    &KINDS
}

/// The most paths that a definition indexes (03 §7.6).
const MAX_INDEXED_PATHS: usize = 32;
/// The most values that a record indexes `exact` or `autocomplete` (03 §7.6).
const MAX_INDEXED_VALUES: usize = 256;

/// The index modes this version has (03 §7).
pub const INDEX_MODES: [&str; 4] = ["exact", "text", "autocomplete", "sort"];

/// Finds a kind by its id.
pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<Arc<Kind>>;

/// Where the definitions that requests have are read (07 §2). They're most of what's in one, and a relay has seen nearly
/// all of them before.
pub trait Definitions {
    /// If a text starts with the definition of a kind in a form that was [read](Self::read) before, that kind, and how long
    /// it is.
    fn seen(&self, text: &str) -> Option<(Arc<Kind>, usize)>;

    /// Reads a definition, which must be that of the kind with this id.
    fn read(&self, id: &str, definition: &str) -> Result<Arc<Kind>, Error>;
}

/// Reads each definition anew.
pub struct Anew;

impl Definitions for Anew {
    fn seen(&self, _: &str) -> Option<(Arc<Kind>, usize)> {
        None
    }

    fn read(&self, id: &str, definition: &str) -> Result<Arc<Kind>, Error> {
        let definition = Value::parse(definition)?;
        if cid::of(&definition) != id {
            return Err(Error::invalid(format!("the definition isn't that of {id}, the record's kind")));
        }
        Kind::parse(&definition).map(Arc::new)
    }
}

/// A kind, by its valid definition.
#[derive(Debug)]
pub struct Kind {
    id: String,
    canonical: String,
    name: String,
    slot: Option<Type>,
    body: Fields,
    types: BTreeMap<String, Type>,
    expires: Expires,
    max_lifetime: Option<i64>,
    deleters: Vec<Path>,
    readers: Option<Vec<Path>>,
    unlisted: Option<String>,
    publish: Publish,
    scope: Vec<Path>,
    signer: Signer,
    indexes: BTreeMap<String, Vec<String>>,
    /// Those of them that it indexes `text`.
    texts: Vec<String>,
    /// Whether a union has a variant that's a `ref`, which no path goes through.
    hides: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expires {
    Optional,
    Required,
    Forbidden,
}

/// What a relay does with a record of a kind (03 §3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    Store,
    Pass,
    Refuse,
}

/// Who signs a kind's records (03 §3.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// One of the author's signing keys.
    Key,
    /// The author's root.
    Root,
    Nobody,
}

/// Where in a record something is (03 §4).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Path {
    Author,
    Slot,
    /// A field of the body.
    Body(String),
}

impl Path {
    fn parse(path: &str) -> Option<Self> {
        match path {
            "author" => Some(Path::Author),
            "slot" => Some(Path::Slot),
            _ => Some(Path::Body(path.strip_prefix("body.")?.to_owned())),
        }
    }

    /// What a record holds there.
    pub fn get<'a>(&self, record: &'a Record) -> Option<&'a Value> {
        match self {
            Path::Author => record.get("author"),
            Path::Slot => record.get("slot"),
            Path::Body(field) => record.body().get(field),
        }
    }
}

/// A type (03 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Type {
    pub shape: Shape,
    /// The modes it's indexed in.
    pub index: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    String { min: Option<i64>, max: Option<i64>, values: Option<Vec<String>>, pattern: Option<Pattern>, ratchet: bool },
    Integer { min: Option<i64>, max: Option<i64> },
    Boolean,
    Timestamp,
    Identity { deletes: bool },
    Id { deletes: bool },
    Address { deletes: bool },
    Cid { from: Vec<Path> },
    Key { role: Vec<Role> },
    Url { max: Option<i64> },
    Base64url { min: Option<i64>, max: Option<i64> },
    Array { of: Box<Type>, min: Option<i64>, max: Option<i64>, unique: bool },
    Object(Fields),
    Map { of: Box<Type>, max: Option<i64> },
    Ref { to: String },
    Union(BTreeMap<String, Type>),
    Filter { max: Option<i64> },
    Ciphertext,
    Encrypted { of: Box<Type>, key: Path },
    Sealed { to: Path, key: Path, kind: Option<Path> },
}

/// What an object holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub fields: BTreeMap<String, Type>,
    pub required: Vec<String>,
    pub required_any: Vec<Vec<String>>,
}

/// What a key is for (03 §5.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Root,
    Signing,
    Encryption,
    File,
}

impl Role {
    /// The type of key that this version allows for it (05 §4).
    fn algorithm(self) -> Algorithm {
        match self {
            Role::Root => Algorithm::SlhDsa,
            Role::Signing => Algorithm::Falcon,
            Role::Encryption => Algorithm::MlKem,
            Role::File => Algorithm::ChaCha,
        }
    }
}

/// What a record names in a field with `deletes` (03 §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Deleted<'a> {
    Id(&'a str),
    Address(&'a str),
    /// All that an identity published.
    Identity(&'a str),
}

impl<'a> Deleted<'a> {
    pub fn as_str(&self) -> &'a str {
        match self {
            Deleted::Id(s) | Deleted::Address(s) | Deleted::Identity(s) => s,
        }
    }
}

fn invalid(at: impl fmt::Display, why: impl fmt::Display) -> Error {
    Error::invalid(format!("{at}: {why}"))
}

/// Where in a record a value is, which is only written out if something is wrong with it.
#[derive(Clone, Copy)]
enum At<'a> {
    Top(&'a str),
    Member(&'a At<'a>, &'a str),
    Element(&'a At<'a>, usize),
}

impl fmt::Display for At<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            At::Top(name) => f.write_str(name),
            At::Member(of, name) => write!(f, "{of}.{name}"),
            At::Element(of, n) => write!(f, "{of}[{n}]"),
        }
    }
}

// Reading a definition (03 §8.2).

/// An object of a definition, whose members are read one by one, so that any left are unknown.
struct Reader<'a> {
    object: &'a Object,
    at: String,
    read: BTreeSet<&'static str>,
}

impl<'a> Reader<'a> {
    fn new(value: &'a Value, at: &str) -> Result<Self, Error> {
        let object = value.as_object().ok_or_else(|| invalid(at, "must be an object"))?;
        Ok(Reader { object, at: at.to_owned(), read: BTreeSet::new() })
    }

    fn get(&mut self, name: &'static str) -> Option<&'a Value> {
        self.read.insert(name);
        self.object.get(name)
    }

    fn error(&self, name: &str, why: impl std::fmt::Display) -> Error {
        invalid(format!("{}.{name}", self.at), why)
    }

    fn need<T>(&self, name: &str, value: Option<T>) -> Result<T, Error> {
        value.ok_or_else(|| invalid(&self.at, format_args!("missing {name}")))
    }

    fn integer(&mut self, name: &'static str, default: i64) -> Result<Option<i64>, Error> {
        let Some(value) = self.get(name) else { return Ok(None) };
        match value.as_integer() {
            Some(n) if n == default => Err(self.error(name, "the default is left out")),
            Some(n) if n >= 0 => Ok(Some(n)),
            _ => Err(self.error(name, "must be an integer")),
        }
    }

    fn min_max(&mut self, most: i64) -> Result<(Option<i64>, Option<i64>), Error> {
        let (min, max) = (self.integer("min", 0)?, self.integer("max", most)?);
        if min.zip(max).is_some_and(|(min, max)| min > max) {
            return Err(self.error("min", "is greater than max"));
        }
        Ok((min, max))
    }

    /// A member that's `true`, or left out.
    fn flag(&mut self, name: &'static str) -> Result<bool, Error> {
        match self.get(name) {
            None => Ok(false),
            Some(Value::Bool(true)) => Ok(true),
            Some(_) => Err(self.error(name, "must be true, or left out")),
        }
    }

    fn string(&mut self, name: &'static str) -> Result<Option<&'a str>, Error> {
        let Some(value) = self.get(name) else { return Ok(None) };
        value.as_str().map(Some).ok_or_else(|| self.error(name, "must be a string"))
    }

    /// One of these, the first of which is the default and so left out.
    fn one_of<T: Copy>(&mut self, name: &'static str, default: T, others: &[(&str, T)]) -> Result<T, Error> {
        let Some(value) = self.string(name)? else { return Ok(default) };
        others.iter().find(|(word, _)| *word == value).map(|(_, t)| *t).ok_or_else(|| self.error(name, "isn't one it may be, or is the default, which is left out"))
    }

    /// An array of different strings, this many.
    fn strings(&mut self, name: &'static str, min: usize, max: usize) -> Result<Option<Vec<&'a str>>, Error> {
        let Some(value) = self.get(name) else { return Ok(None) };
        strings(value, min, max).map(Some).ok_or_else(|| self.error(name, format_args!("must be an array of {min} to {max} different strings")))
    }

    /// Paths, which are of the form that they have but may not lead anywhere.
    fn paths(&mut self, name: &'static str, min: usize, max: usize) -> Result<Option<Vec<Path>>, Error> {
        let Some(paths) = self.strings(name, min, max)? else { return Ok(None) };
        let paths = paths.into_iter().map(|p| Path::parse(p).ok_or_else(|| self.error(name, format_args!("{p} is no path"))));
        paths.collect::<Result<_, _>>().map(Some)
    }

    fn path(&mut self, name: &'static str) -> Result<Option<Path>, Error> {
        let Some(path) = self.string(name)? else { return Ok(None) };
        Path::parse(path).map(Some).ok_or_else(|| self.error(name, format_args!("{path} is no path")))
    }

    /// Types by name.
    fn types(&mut self, name: &'static str) -> Result<Option<BTreeMap<String, Type>>, Error> {
        let Some(value) = self.get(name) else { return Ok(None) };
        let members = value.as_object().filter(|o| o.len() <= 64).ok_or_else(|| self.error(name, "must be an object of at most 64 members"))?;
        let mut out = BTreeMap::new();
        for (member, value) in members {
            if !json::is_name(member) {
                return Err(self.error(name, format_args!("{member:?} is no name for a member")));
            }
            out.insert(member.clone(), Type::read(value, &format!("{}.{name}.{member}", self.at))?);
        }
        Ok(Some(out))
    }

    fn of(&mut self) -> Result<Box<Type>, Error> {
        let of = self.get("of");
        Ok(Box::new(Type::read(self.need("of", of)?, &format!("{}.of", self.at))?))
    }

    fn done(self) -> Result<(), Error> {
        match self.object.keys().find(|k| !self.read.contains(k.as_str())) {
            Some(k) => Err(invalid(&self.at, format_args!("takes no {k}"))),
            None => Ok(()),
        }
    }
}

/// Different strings, this many.
fn strings(value: &Value, min: usize, max: usize) -> Option<Vec<&str>> {
    let strings: Vec<&str> = value.as_array()?.iter().map(Value::as_str).collect::<Option<_>>()?;
    let different = strings.iter().collect::<BTreeSet<_>>().len() == strings.len();
    (different && (min..=max).contains(&strings.len())).then_some(strings)
}

fn owned(strings: Vec<&str>) -> Vec<String> {
    strings.into_iter().map(str::to_owned).collect()
}

impl Type {
    /// Reads a type, but for the rules on where it is.
    fn read(value: &Value, at: &str) -> Result<Self, Error> {
        let mut r = Reader::new(value, at)?;
        let name = r.string("type")?;
        let shape = match r.need("type", name)? {
            "string" => {
                let (min, max) = r.min_max(-1)?;
                let values = r.strings("values", 1, 64)?;
                if values.iter().flatten().any(|v| v.chars().count() > 256) {
                    return Err(r.error("values", "has one of over 256 characters"));
                }
                let pattern = match r.string("pattern")? {
                    Some("") => return Err(r.error("pattern", "is empty")),
                    Some(pattern) => Some(Pattern::parse(pattern).map_err(|e| invalid(at, e.message))?),
                    None => None,
                };
                Shape::String { min, max, values: values.map(owned), pattern, ratchet: r.flag("ratchet")? }
            }
            "integer" => {
                let (min, max) = r.min_max(MAX_INTEGER)?;
                Shape::Integer { min, max }
            }
            "boolean" => Shape::Boolean,
            "timestamp" => Shape::Timestamp,
            "identity" => Shape::Identity { deletes: r.flag("deletes")? },
            "id" => Shape::Id { deletes: r.flag("deletes")? },
            "address" => Shape::Address { deletes: r.flag("deletes")? },
            "cid" => Shape::Cid { from: r.paths("from", 1, 16)?.unwrap_or_default() },
            "key" => {
                let roles = r.strings("role", 1, 4)?.unwrap_or_default().into_iter().map(|role| match role {
                    "root" => Ok(Role::Root),
                    "signing" => Ok(Role::Signing),
                    "encryption" => Ok(Role::Encryption),
                    "file" => Ok(Role::File),
                    _ => Err(r.error("role", format_args!("there's no {role}"))),
                });
                Shape::Key { role: roles.collect::<Result<_, _>>()? }
            }
            "url" => Shape::Url { max: r.integer("max", -1)? },
            "base64url" => {
                let (min, max) = r.min_max(-1)?;
                Shape::Base64url { min, max }
            }
            "array" => {
                let (min, max) = r.min_max(-1)?;
                Shape::Array { of: r.of()?, min, max, unique: r.flag("unique")? }
            }
            "object" => Shape::Object(Fields::read(&mut r)?),
            "map" => Shape::Map { of: r.of()?, max: r.integer("max", -1)? },
            "ref" => {
                let to = r.string("to")?;
                Shape::Ref { to: r.need("to", to)?.to_owned() }
            }
            "union" => {
                let variants = r.types("variants")?.filter(|v| !v.is_empty());
                Shape::Union(r.need("variants", variants)?)
            }
            "filter" => Shape::Filter { max: r.integer("max", -1)? },
            "ciphertext" => Shape::Ciphertext,
            "encrypted" => {
                let key = r.path("key")?;
                Shape::Encrypted { of: r.of()?, key: r.need("key", key)? }
            }
            "sealed" => {
                let (to, key) = (r.path("to")?, r.path("key")?);
                Shape::Sealed { to: r.need("to", to)?, key: r.need("key", key)?, kind: r.path("kind")? }
            }
            other => return Err(r.error("type", format_args!("there's no {other}"))),
        };
        let index = r.strings("index", 1, usize::MAX)?.unwrap_or_default();
        if index.iter().any(|mode| !(1..=32).contains(&mode.len()) || !mode.bytes().all(|b| b.is_ascii_lowercase())) {
            return Err(r.error("index", "a mode is a word of the letters a to z"));
        }
        let index = owned(index);
        r.done()?;
        Ok(Type { shape, index })
    }

    /// Whether it's of one value that `exact` indexes (03 §7).
    fn is_scalar(&self) -> bool {
        use Shape::*;
        matches!(self.shape, String { .. } | Integer { .. } | Boolean | Timestamp | Identity { .. } | Id { .. } | Address { .. } | Cid { .. } | Key { .. } | Url { .. })
    }

    /// Whether records can be sorted by it, and if so, whether as integers.
    fn sorts(&self) -> Option<bool> {
        (self.is_scalar() && self.shape != Shape::Boolean).then_some(matches!(self.shape, Shape::Integer { .. }))
    }

    /// The type itself, or an array's elements'.
    fn element(&self) -> &Type {
        match &self.shape {
            Shape::Array { of, .. } => of,
            _ => self,
        }
    }

    fn deletes(&self) -> bool {
        matches!(self.shape, Shape::Identity { deletes: true } | Shape::Id { deletes: true } | Shape::Address { deletes: true })
    }

    /// Whether there's a union in it with a variant that's a `ref`.
    fn hides(&self) -> bool {
        match &self.shape {
            Shape::Array { of, .. } => of.hides(),
            Shape::Object(t) => t.fields.values().any(Type::hides),
            Shape::Union(variants) => variants.values().any(|t| matches!(t.shape, Shape::Ref { .. }) || t.hides()),
            _ => false,
        }
    }

    /// The part of a value that paths lead to (03 §7.5).
    fn visible(&self, value: &Value) -> Value {
        match (&self.shape, value) {
            (Shape::Array { of, .. }, Value::Array(items)) => Value::Array(items.iter().map(|v| of.visible(v)).collect()),
            (Shape::Object(t), Value::Object(object)) => t.visible(object).into(),
            (Shape::Union(variants), Value::Object(object)) => {
                let name = object.get("variant").cloned().unwrap_or(Value::Null);
                let mut out = match name.as_str().and_then(|n| variants.get(n)) {
                    Some(Type { shape: Shape::Object(t), .. }) => t.visible(object),
                    _ => Object::new(),
                };
                out.insert("variant".to_owned(), name);
                out.into()
            }
            _ => value.clone(),
        }
    }

    fn is_identities(&self) -> bool {
        matches!(self.element().shape, Shape::Identity { .. })
    }

    fn is_indexed(&self, mode: &str) -> bool {
        self.index.iter().any(|m| m == mode)
    }
}

impl Fields {
    fn visible(&self, object: &Object) -> Object {
        object.iter().filter_map(|(name, value)| Some((name.clone(), self.fields.get(name)?.visible(value)))).collect()
    }

    fn read(r: &mut Reader) -> Result<Self, Error> {
        let fields = r.types("fields")?;
        let fields = r.need("fields", fields)?;
        let required = owned(r.strings("required", 1, 64)?.unwrap_or_default());
        let groups = match r.get("requiredAny") {
            None => Vec::new(),
            Some(value) => {
                let groups = value.as_array().filter(|g| (1..=8).contains(&g.len())).and_then(|g| g.iter().map(|g| strings(g, 2, 16).map(owned)).collect::<Option<Vec<_>>>());
                let groups = groups.ok_or_else(|| r.error("requiredAny", "must be 1 to 8 groups of 2 to 16 different members"))?;
                if groups.iter().collect::<BTreeSet<_>>().len() < groups.len() {
                    return Err(r.error("requiredAny", "has a group twice"));
                }
                groups
            }
        };
        match required.iter().chain(groups.iter().flatten()).find(|name| !fields.contains_key(*name)) {
            Some(name) => Err(invalid(&r.at, format_args!("requires {name}, which isn't in its fields"))),
            None => Ok(Fields { fields, required, required_any: groups }),
        }
    }
}

/// Where a type is, which says what it may take.
#[derive(Clone, Copy)]
struct Place {
    /// Whether a query's path can lead to it (03 §7.5).
    reachable: bool,
    /// Whether it's the type of a field or of an object's member.
    member: bool,
    /// Whether there's one value at its path, which goes through no array.
    single: bool,
    /// Whether it's the type of a field of the body.
    field: bool,
    /// Whether it's of what such a field's array holds.
    element: bool,
}

const NOWHERE: Place = Place { reachable: false, member: false, single: true, field: false, element: false };

/// What's at a path that queries reach. One reached through several variants of a union is indexed one way.
struct Indexed {
    modes: Vec<String>,
    /// Whether it's sorted by, and then whether as integers.
    sorts: Option<bool>,
}

impl Kind {
    /// Reads a definition and checks it (03 §8.2).
    pub fn parse(definition: &Value) -> Result<Self, Error> {
        let mut r = Reader::new(definition, "definition")?;
        let name = r.string("name")?;
        let name = r.need("name", name)?;
        let words = |name: &str| name.split('-').all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
        if name.len() > 64 || !words(name) {
            return Err(r.error("name", "must be lowercase words of letters and digits, joined by single hyphens"));
        }
        let slot = r.get("slot").map(|t| Type::read(t, "definition.slot")).transpose()?;
        let body = r.get("body");
        let Shape::Object(body) = Type::read(r.need("body", body)?, "definition.body")?.shape else { return Err(r.error("body", "must be an object")) };
        if definition.get("body").is_some_and(|b| b.get("index").is_some()) {
            return Err(r.error("body", "takes no index"));
        }
        let types = r.types("types")?;
        if types.as_ref().is_some_and(BTreeMap::is_empty) {
            return Err(r.error("types", "the default is left out"));
        }
        let expires = r.one_of("expires", Expires::Optional, &[("required", Expires::Required), ("forbidden", Expires::Forbidden)])?;
        let max_lifetime = r.integer("maxLifetime", 0)?;
        let deleters = r.paths("deleters", 0, 8)?;
        let readers = r.paths("readers", 1, 8)?;
        let unlisted = match r.path("unlisted")? {
            None => None,
            Some(Path::Body(field)) => Some(field),
            Some(_) => return Err(r.error("unlisted", "must be a field of the body")),
        };
        let publish = r.one_of("publish", Publish::Store, &[("pass", Publish::Pass), ("refuse", Publish::Refuse)])?;
        let scope = r.paths("scope", 1, 8)?;
        let signer = r.one_of("key", Signer::Key, &[("root", Signer::Root), ("null", Signer::Nobody)])?;
        r.done()?;
        let canonical = definition.canonical();
        let given = deleters.is_some();
        let mut kind = Kind {
            id: cid::of_bytes(canonical.as_bytes()),
            canonical,
            name: name.to_owned(),
            slot,
            body,
            types: types.unwrap_or_default(),
            expires,
            max_lifetime,
            deleters: deleters.unwrap_or_else(|| vec![Path::Author]),
            readers,
            unlisted,
            publish,
            scope: scope.unwrap_or_default(),
            signer,
            indexes: BTreeMap::new(),
            texts: Vec::new(),
            hides: false,
        };
        kind.hides = kind.body.fields.values().any(Type::hides);
        kind.check_members(given)?;
        kind.check_types()?;
        kind.texts = kind.indexes.keys().filter(|path| kind.is_indexed(path, "text")).cloned().collect();
        Ok(kind)
    }

    /// The rules on a definition's members and what they have beside them (03 §3).
    fn check_members(&self, deleters_given: bool) -> Result<(), Error> {
        let no = |member: &str, why: &str| Err(invalid(format!("definition.{member}"), why));
        if let Some(slot) = &self.slot
            && !matches!(slot.shape, Shape::String { .. } | Shape::Identity { .. } | Shape::Id { .. } | Shape::Address { .. } | Shape::Cid { .. })
        {
            return no("slot", "must be a string, an identity, an id, an address or a cid");
        }
        if self.max_lifetime.is_some() && self.expires == Expires::Forbidden {
            return no("maxLifetime", "not with expires forbidden");
        }
        if deleters_given && self.deleters == [Path::Author] {
            return no("deleters", "the default is left out");
        }
        match self.signer {
            Signer::Key => {}
            Signer::Root if !deleters_given || !self.deleters.is_empty() => return no("key", "root goes only with deleters []"),
            Signer::Nobody if self.slot.is_some() || !deleters_given => return no("key", "null goes only without a slot, and with deleters"),
            _ if !self.scope.is_empty() => return no("scope", "not with a key that isn't a signing key"),
            _ => {}
        }
        for (member, paths) in [("deleters", &self.deleters), ("readers", self.readers.as_ref().unwrap_or(&Vec::new()))] {
            for path in paths {
                if *path == Path::Author && self.signer == Signer::Nobody {
                    return no(member, "a record by nobody has no author to name");
                }
                if !self.type_at(path).is_some_and(|t| t.is_identities()) {
                    return no(member, "must be paths to identities");
                }
            }
        }
        if self.slot.is_some() && self.deleters.iter().any(|p| matches!(p, Path::Body(_))) {
            return no("deleters", "a field of the body only in a regular kind");
        }
        if let Some(readers) = &self.readers
            && !readers.iter().all(|p| self.is_always(p) && (!matches!(p, Path::Body(_)) || self.type_at(p).is_some_and(|t| t.is_indexed("exact"))))
        {
            return no("readers", "must be of what's always there, and indexed exact if in the body");
        }
        if let Some(field) = &self.unlisted {
            let path = Path::Body(field.clone());
            let right = self.type_at(&path).is_some_and(|t| matches!(t.shape, Shape::String { .. } | Shape::Cid { .. }) && t.is_indexed("exact"));
            if !right || !self.is_always(&path) {
                return no("unlisted", "must be a required field of type string or cid, indexed exact");
            }
            if self.readers.is_some() {
                return no("unlisted", "not with readers");
            }
        }
        if self.from().iter().any(|p| *p == Path::Slot || self.type_at(p).is_none()) {
            return no("slot.from", "must be of author, or fields of the body");
        }
        for path in &self.scope {
            let narrows = |t: &Type| {
                *path == Path::Slot
                    || matches!(t.shape, Shape::String { .. } | Shape::Url { .. })
                    || matches!(&t.shape, Shape::Array { of, .. } if matches!(of.shape, Shape::Cid { .. }))
            };
            if *path == Path::Author || !self.type_at(path).is_some_and(narrows) {
                return no("scope", "must be of slot, or fields of type string or url, or arrays of cid");
            }
        }
        if self.body.fields.values().filter(|t| matches!(t.shape, Shape::String { ratchet: true, .. })).count() > 1 {
            return no("body", "only one field may have ratchet");
        }
        if self.can_delete() {
            let stays = self.slot.is_none() && self.expires == Expires::Forbidden && self.deleters.is_empty() && self.publish == Publish::Store;
            if !stays || self.readers.is_some() || self.unlisted.is_some() || self.signer == Signer::Nobody {
                return no("body", "a kind that deletes has no slot, readers or unlisted, expires forbidden, deleters [], and isn't by nobody or passed on");
            }
            let all = self.body.fields.values().any(|t| matches!(t.element().shape, Shape::Identity { deletes: true }));
            if all && self.signer != Signer::Root {
                return no("body", "only a kind with key root deletes all of an identity's");
            }
        }
        Ok(())
    }

    /// The rules on types and where they are (03 §5, §6), and the paths they index (03 §7).
    fn check_types(&mut self) -> Result<(), Error> {
        let mut found = BTreeMap::new();
        if let Some(slot) = &self.slot {
            self.check_type(slot, "definition.slot", "", NOWHERE, &mut found)?;
        }
        for (name, t) in &self.types {
            let at = format!("definition.types.{name}");
            if matches!(t.shape, Shape::Ref { .. }) {
                return Err(invalid(&at, "can't be only a ref"));
            }
            self.check_type(t, &at, "", NOWHERE, &mut found)?;
        }
        for (name, t) in &self.body.fields {
            let place = Place { reachable: true, member: true, single: true, field: true, element: false };
            self.check_type(t, &format!("definition.body.fields.{name}"), &format!("body.{name}"), place, &mut found)?;
        }
        self.indexes = found.into_iter().filter(|(_, i)| !i.modes.is_empty()).map(|(path, i)| (path, i.modes)).collect();
        if self.indexes.len() > MAX_INDEXED_PATHS {
            return Err(invalid("definition", format_args!("indexes more than {MAX_INDEXED_PATHS} paths")));
        }
        Ok(())
    }

    fn check_type(&self, t: &Type, at: &str, path: &str, place: Place, found: &mut BTreeMap<String, Indexed>) -> Result<(), Error> {
        let no = |why: &str| Err(invalid(at, why));
        if t.deletes() && !place.field && !place.element {
            return no("only a field's type, or its array's elements', takes deletes");
        }
        self.index_type(t, at, path, place, found)?;
        let inside = Place { member: false, field: false, element: false, ..place };
        match &t.shape {
            Shape::String { ratchet: true, values, .. } if !place.field || self.slot.is_none() || values.is_none() => {
                return no("ratchet goes only on a field with values, in an addressable kind");
            }
            Shape::Cid { from } if !from.is_empty() && at != "definition.slot" => return no("only a slot takes from"),
            Shape::Encrypted { of, key } => {
                if !place.field || self.signer == Signer::Nobody {
                    return no("only a field's type is encrypted, and none in a kind by nobody");
                }
                self.check_opens(at, key, |s| matches!(s, Shape::Cid { .. }))?;
                self.check_type(of, &format!("{at}.of"), "", NOWHERE, found)?;
            }
            Shape::Sealed { to, key, kind } => {
                if !place.field {
                    return no("only a field's type is sealed");
                }
                self.check_opens(at, to, |s| matches!(s, Shape::Identity { .. }))?;
                for path in [Some(key), kind.as_ref()].into_iter().flatten() {
                    self.check_opens(at, path, |s| matches!(s, Shape::Cid { .. }))?;
                }
            }
            Shape::Ref { to } if !self.types.contains_key(to) => return no("names no type in types"),
            Shape::Array { of, .. } => {
                let place = Place { member: matches!(of.shape, Shape::Union(_)), single: false, element: place.field, ..inside };
                self.check_type(of, &format!("{at}.of"), path, place, found)?;
            }
            Shape::Map { of, .. } => self.check_type(of, &format!("{at}.of"), "", NOWHERE, found)?,
            Shape::Object(object) => {
                for (name, t) in &object.fields {
                    self.check_type(t, &format!("{at}.fields.{name}"), &format!("{path}.{name}"), Place { member: true, ..inside }, found)?;
                }
            }
            Shape::Union(variants) => {
                for (name, t) in variants {
                    let named = match &t.shape {
                        Shape::Ref { to } => self.types.get(to),
                        _ => Some(t),
                    };
                    if !named.is_some_and(|t| matches!(&t.shape, Shape::Object(o) if !o.fields.contains_key("variant"))) {
                        return no("its variants must be objects, or refs to them, without a field variant");
                    }
                    self.check_type(t, &format!("{at}.variants.{name}"), path, inside, found)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Checks a path to what opens a ciphertext, which is always there (03 §5.19).
    fn check_opens(&self, at: &str, path: &Path, right: fn(&Shape) -> bool) -> Result<(), Error> {
        if *path != Path::Author && self.is_always(path) && self.type_at(path).is_some_and(|t| right(&t.shape)) {
            return Ok(());
        }
        Err(invalid(at, "must name the slot or required fields, of the right types"))
    }

    fn index_type(&self, t: &Type, at: &str, path: &str, place: Place, found: &mut BTreeMap<String, Indexed>) -> Result<(), Error> {
        // A union's index is of its `variant`, a string.
        let is_union = matches!(t.shape, Shape::Union(_));
        let is_string = is_union || matches!(t.element().shape, Shape::String { .. });
        if !place.reachable || !place.member {
            return if t.index.is_empty() { Ok(()) } else { Err(invalid(at, "takes no index here")) };
        }
        let sorts = if is_union { Some(false) } else { t.sorts() };
        for mode in &t.index {
            let right = match mode.as_str() {
                "exact" => is_union || t.element().is_scalar(),
                "text" | "autocomplete" => is_string,
                "sort" => place.single && sorts.is_some(),
                _ => true,
            };
            if !right {
                return Err(invalid(at, format_args!("can't be indexed {mode}")));
            }
        }
        let path = if is_union { format!("{path}.variant") } else { path.to_owned() };
        let new = Indexed { modes: t.index.clone(), sorts: sorts.filter(|_| t.is_indexed("sort")) };
        if let Some(old) = found.get(&path) {
            let same = old.modes.len() == new.modes.len() && new.modes.iter().all(|m| old.modes.contains(m)) && old.sorts == new.sorts;
            return if same { Ok(()) } else { Err(invalid(at, format_args!("{path} is indexed another way elsewhere in its union"))) };
        }
        found.insert(path, new);
        Ok(())
    }

    fn type_at(&self, path: &Path) -> Option<&Type> {
        static AUTHOR: Type = Type { shape: Shape::Identity { deletes: false }, index: Vec::new() };
        match path {
            Path::Author => Some(&AUTHOR),
            Path::Slot => self.slot.as_ref(),
            Path::Body(field) => self.body.fields.get(field),
        }
    }

    /// Whether every record has something at a path that there is.
    fn is_always(&self, path: &Path) -> bool {
        match path {
            Path::Body(field) => self.body.required.contains(field),
            _ => true,
        }
    }

    // What it says.

    /// Its id, the CID of its definition.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Its definition in canonical form, as relays serve it (07 §4.1).
    pub fn canonical(&self) -> &str {
        &self.canonical
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_addressable(&self) -> bool {
        self.slot.is_some()
    }

    pub fn fields(&self) -> &BTreeMap<String, Type> {
        &self.body.fields
    }

    pub fn deleters(&self) -> &[Path] {
        &self.deleters
    }

    /// Who may read its records, if not anyone.
    pub fn readers(&self) -> Option<&[Path]> {
        self.readers.as_deref()
    }

    /// The field whose value one must know to find its records, if it's unlisted.
    pub fn unlisted(&self) -> Option<&str> {
        self.unlisted.as_deref()
    }

    pub fn publish(&self) -> Publish {
        self.publish
    }

    pub fn scope(&self) -> &[Path] {
        &self.scope
    }

    pub fn signer(&self) -> Signer {
        self.signer
    }

    /// What its records' slots are made from, if from anything (03 §3.2).
    pub fn from(&self) -> &[Path] {
        match &self.slot {
            Some(Type { shape: Shape::Cid { from }, .. }) => from,
            _ => &[],
        }
    }

    /// The paths it indexes, such as `body.topics`, and the modes of each.
    pub fn indexes(&self) -> &BTreeMap<String, Vec<String>> {
        &self.indexes
    }

    pub fn is_indexed(&self, path: &str, mode: &str) -> bool {
        self.indexes.get(path).is_some_and(|modes| modes.iter().any(|m| m == mode))
    }

    /// The paths that it indexes `text`.
    pub(crate) fn texts(&self) -> &[String] {
        &self.texts
    }

    /// Whether its records can delete others (03 §6.2).
    pub fn can_delete(&self) -> bool {
        self.body.fields.values().any(|t| t.element().deletes())
    }

    /// The field that its versions only move forward by, and that field's values in order (03 §6.1).
    pub fn ratchet(&self) -> Option<(&str, &[String])> {
        self.body.fields.iter().find_map(|(name, t)| match &t.shape {
            Shape::String { ratchet: true, values: Some(values), .. } => Some((name.as_str(), &values[..])),
            _ => None,
        })
    }

    /// How far along its kind's ratchet a record is: 0 if it doesn't have the field, or there's none.
    pub fn step(&self, record: &Record) -> usize {
        self.ratchet().and_then(|(field, values)| {
            let value = record.body().get(field)?.as_str()?;
            Some(values.iter().position(|v| v == value)? + 1)
        }).unwrap_or(0)
    }

    /// What a record of the kind deletes, each once: ids, then addresses, then an identity.
    pub fn deleted<'a>(&self, record: &'a Record) -> BTreeSet<Deleted<'a>> {
        let mut out = BTreeSet::new();
        for (name, t) in &self.body.fields {
            let element = t.element();
            let Some(value) = record.body().get(name).filter(|_| element.deletes()) else { continue };
            for s in elements(value).iter().filter_map(Value::as_str) {
                out.insert(match element.shape {
                    Shape::Id { .. } => Deleted::Id(s),
                    Shape::Address { .. } => Deleted::Address(s),
                    _ => Deleted::Identity(s),
                });
            }
        }
        out
    }

    /// Whether this identity may delete a record of the kind (04 §5).
    pub fn may_delete(&self, who: &str, record: &Record) -> bool {
        names(&self.deleters, record, who)
    }

    /// Whether this identity may read a record of the kind (08 §12).
    pub fn may_read(&self, who: Option<&str>, record: &Record) -> bool {
        self.readers.as_ref().is_none_or(|readers| who.is_some_and(|who| names(readers, record, who)))
    }

    /// Whether a path in the body goes through a union, of which conditions may see less than there is: see
    /// [`Kind::visible`].
    pub(crate) fn is_through_union(&self, path: &str) -> bool {
        let mut fields = Some(&self.body);
        for name in path.split('.') {
            fields = match fields.and_then(|f| f.fields.get(name)).map(|t| &t.element().shape) {
                Some(Shape::Union(_)) => return true,
                Some(Shape::Object(t)) => Some(t),
                _ => None,
            };
        }
        false
    }

    /// A record's body, as conditions on paths in it see it: without what's in a union's variant that's a `ref`.
    pub(crate) fn visible<'a>(&self, record: &'a Record) -> Cow<'a, Object> {
        if self.hides { Cow::Owned(self.body.visible(record.body())) } else { Cow::Borrowed(record.body()) }
    }

    /// The values that a record has at a path the kind indexes, such as `body.topics`, each once. Of a
    /// path through a union, those of the variants that have it.
    pub fn values<'a>(&self, record: &'a Record, path: &str) -> Vec<&'a Value> {
        let mut out = Vec::new();
        if let Some(path) = path.strip_prefix("body.") {
            collect_object(&self.body, record.body(), path, &mut out);
        }
        if out.len() > 1 {
            let mut seen = BTreeSet::new();
            out.retain(|v| seen.insert(*v));
        }
        out
    }

    // Checking a record (03 §8.1).

    /// Checks that a record, whose envelope has been checked, follows this, its kind.
    pub(crate) fn check(&self, record: &Record) -> Result<(), Error> {
        let no = |why: &str| Err(Error::invalid(format!("records of kind {} {why}", self.name)));
        match (&self.slot, record.slot()) {
            (Some(_), None) => return no("are addressable, with slot and updated"),
            (None, Some(_)) => return no("are regular, without slot or updated"),
            (Some(t), Some(_)) => self.check_value(t, record.get("slot").expect("just seen"), "slot")?,
            (None, None) => {}
        }
        match (self.signer, record.author() == NOBODY) {
            (Signer::Nobody, false) => return no("are by nobody"),
            (Signer::Root | Signer::Key, true) => return no("are by somebody"),
            (Signer::Root, _) if !record.names_root() => return no("are signed by the author's root"),
            (Signer::Key, _) if record.names_root() => return no("are signed by a signing key, not the root"),
            _ => {}
        }
        match (self.expires, record.expires()) {
            (Expires::Forbidden, Some(_)) => return no("can't expire"),
            (Expires::Required, None) => return no("must have expires"),
            (_, Some(expires)) if self.max_lifetime.is_some_and(|most| time::millis(expires) - time::millis(record.time()) > most.saturating_mul(1000)) => {
                return no("must expire sooner");
            }
            _ => {}
        }
        self.check_object(&self.body, record.body(), At::Top("body"))?;
        if !self.from().is_empty() && record.slot() != Some(&self.slot_of(record)) {
            return no("have a slot made from what they hold, and this isn't it");
        }
        let count = |modes: &[String]| modes.iter().any(|m| m == "exact" || m == "autocomplete");
        if self.indexes.iter().filter(|(_, modes)| count(modes)).map(|(path, _)| self.values(record, path).len()).sum::<usize>() > MAX_INDEXED_VALUES {
            return no("have at most 256 values indexed exact or autocomplete");
        }
        self.check_deletes(record)
    }

    /// What else its author may not delete stays, and the record is valid all the same (04 §5).
    fn check_deletes(&self, record: &Record) -> Result<(), Error> {
        if self.deleted(record).iter().any(|deleted| matches!(deleted, Deleted::Identity(who) if *who != record.author())) {
            return Err(Error::invalid("a record deletes all of nobody's but its author's"));
        }
        Ok(())
    }

    /// The slot that a record's is made from what it holds (03 §3.2).
    pub fn slot_of(&self, record: &Record) -> String {
        let mut out = Object::new();
        let mut body = Object::new();
        for path in self.from() {
            let Some(value) = path.get(record).cloned() else { continue };
            match path {
                Path::Body(field) => body.insert(field.clone(), value),
                _ => out.insert("author".to_owned(), value),
            };
        }
        if !body.is_empty() {
            out.insert("body".to_owned(), body.into());
        }
        cid::of(&out.into())
    }

    fn check_object(&self, t: &Fields, object: &Object, at: At) -> Result<(), Error> {
        self.check_members_of(t, object.iter(), &|name| object.contains_key(name), at)
    }

    fn check_members_of<'a>(&self, t: &Fields, members: impl Iterator<Item = (&'a String, &'a Value)>, has: &dyn Fn(&str) -> bool, at: At) -> Result<(), Error> {
        for (name, value) in members {
            let t = t.fields.get(name).ok_or_else(|| invalid(at, format_args!("unknown member {name}")))?;
            self.check_at(t, value, At::Member(&at, name))?;
        }
        if let Some(name) = t.required.iter().find(|name| !has(name)) {
            return Err(invalid(at, format_args!("missing {name}")));
        }
        match t.required_any.iter().find(|group| !group.iter().any(|name| has(name))) {
            Some(group) => Err(invalid(at, format_args!("must have at least one of {}", group.join(", ")))),
            None => Ok(()),
        }
    }

    /// Checks a value against a type, all the way down.
    pub fn check_value(&self, t: &Type, value: &Value, at: &str) -> Result<(), Error> {
        self.check_at(t, value, At::Top(at))
    }

    fn check_at(&self, t: &Type, value: &Value, at: At) -> Result<(), Error> {
        let no = |why: &str| Err(invalid(at, why));
        let string = || value.as_str().ok_or_else(|| invalid(at, "must be a string"));
        let within = |n: usize, min: Option<i64>, max: Option<i64>, what: &str| {
            let n = n as i64;
            if min.is_some_and(|min| n < min) || max.is_some_and(|max| n > max) { Err(invalid(at, format_args!("has too many or too few {what}"))) } else { Ok(()) }
        };
        let ensure = |right: bool, why: &str| if right { Ok(()) } else { no(why) };
        match &t.shape {
            Shape::String { min, max, values, pattern, .. } => {
                let s = string()?;
                within(s.chars().count(), *min, *max, "characters")?;
                ensure(values.as_ref().is_none_or(|v| v.iter().any(|v| v == s)), "isn't one of the values it may have")?;
                ensure(pattern.as_ref().is_none_or(|p| p.matches(s)), "doesn't match the pattern")
            }
            Shape::Integer { min, max } => {
                let n = value.as_integer().ok_or_else(|| invalid(at, "must be an integer"))?;
                ensure(min.is_none_or(|min| n >= min) && max.is_none_or(|max| n <= max), "is too large or too small")
            }
            Shape::Boolean => ensure(value.as_bool().is_some(), "must be true or false"),
            Shape::Timestamp => ensure(time::is_timestamp(string()?), "must be a timestamp"),
            Shape::Identity { .. } => ensure(Identity::parse(string()?).is_some(), "must be an identity, a DID"),
            Shape::Id { .. } | Shape::Cid { .. } => ensure(cid::is_well_formed(string()?), "must be a CID"),
            Shape::Address { .. } => ensure(Address::parse(string()?).is_some(), "must be an address"),
            Shape::Key { role } => match Key::parse(string()?) {
                Some(Key::Supported { algorithm, .. }) => ensure(role.is_empty() || role.iter().any(|r| r.algorithm() == algorithm), "is a key for something else"),
                Some(Key::Unsupported { .. }) => Ok(()),
                None => no("must be a key"),
            },
            Shape::Url { max } => {
                let s = string()?;
                within(s.chars().count(), None, *max, "characters")?;
                ensure(uri::is_url(s), "must be an absolute URL, in its one form")
            }
            Shape::Base64url { min, max } => {
                let s = string()?;
                within(s.len(), *min, *max, "characters")?;
                ensure(data_encoding::BASE64URL_NOPAD.decode(s.as_bytes()).is_ok(), "must be base64url without padding")
            }
            Shape::Ciphertext => ensure(ciphertext::is_well_formed(string()?), "must be a ciphertext"),
            Shape::Encrypted { .. } | Shape::Sealed { .. } => ensure(ciphertext::is_sealed(string()?), "must be a ciphertext, and long enough"),
            Shape::Array { of, min, max, unique } => {
                let items = value.as_array().ok_or_else(|| invalid(at, "must be an array"))?;
                within(items.len(), *min, *max, "elements")?;
                for (i, item) in items.iter().enumerate() {
                    self.check_at(of, item, At::Element(&at, i))?;
                }
                ensure(!unique || items.len() < 2 || items.iter().collect::<BTreeSet<_>>().len() == items.len(), "has an element twice")
            }
            Shape::Object(t) => self.check_object(t, value.as_object().ok_or_else(|| invalid(at, "must be an object"))?, at),
            Shape::Map { of, max } => {
                let object = value.as_object().ok_or_else(|| invalid(at, "must be an object"))?;
                within(object.len(), None, *max, "members")?;
                for (name, value) in object {
                    ensure(json::is_name(name), "has a member whose name isn't one")?;
                    self.check_at(of, value, At::Member(&at, name))?;
                }
                Ok(())
            }
            Shape::Ref { to } => self.check_at(&self.types[to], value, at),
            Shape::Union(variants) => {
                let object = value.as_object().ok_or_else(|| invalid(at, "must be an object"))?;
                let t = object.get("variant").and_then(Value::as_str).and_then(|name| variants.get(name)).ok_or_else(|| invalid(at, "names no variant that it may be"))?;
                let t = match &t.shape {
                    Shape::Ref { to } => &self.types[to],
                    _ => t,
                };
                let Shape::Object(t) = &t.shape else { unreachable!("variants are objects") };
                self.check_members_of(t, object.iter().filter(|(name, _)| *name != "variant"), &|name| object.contains_key(name), at)
            }
            Shape::Filter { max } => {
                filter::Filter::parse_alone(value).map_err(|e| invalid(at, e.message))?;
                within(value.canonical().len(), None, *max, "bytes")
            }
        }
    }
}

fn names(paths: &[Path], record: &Record, who: &str) -> bool {
    paths.iter().filter_map(|p| p.get(record)).any(|v| elements(v).iter().any(|v| v.as_str() == Some(who)))
}

/// A value's elements if it's an array, or else itself.
fn elements(value: &Value) -> &[Value] {
    match value {
        Value::Array(items) => items,
        one => std::slice::from_ref(one),
    }
}

/// Adds the values at a path, as far as types lead there (03 §7.5).
fn collect<'a>(t: &Type, value: &'a Value, path: &str, out: &mut Vec<&'a Value>) {
    match (&t.shape, value) {
        (Shape::Array { of, .. }, Value::Array(items)) => items.iter().for_each(|item| collect(of, item, path, out)),
        (Shape::Object(t), Value::Object(object)) if !path.is_empty() => collect_object(t, object, path, out),
        (Shape::Union(variants), Value::Object(object)) => {
            let Some(name) = object.get("variant") else { return };
            if path == "variant" {
                out.push(name);
            } else if let Some(Type { shape: Shape::Object(t), .. }) = name.as_str().and_then(|n| variants.get(n)) {
                collect_object(t, object, path, out);
            }
        }
        (Shape::Ref { .. } | Shape::Map { .. } | Shape::Object(_), _) => {}
        _ if path.is_empty() => out.push(value),
        _ => {}
    }
}

fn collect_object<'a>(t: &Fields, object: &'a Object, path: &str, out: &mut Vec<&'a Value>) {
    let (name, rest) = path.split_once('.').unwrap_or((path, ""));
    if let Some((t, value)) = t.fields.get(name).zip(object.get(name)) {
        collect(t, value, rest, out);
    }
}
