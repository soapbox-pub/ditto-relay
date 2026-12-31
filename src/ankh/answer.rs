//! What the relay answers, as the protocol writes it (07 §1.6, §2).

use ankh::json::{Object, Value};

use super::store::{Fail, Refusal, Result, Taken, With};

/// An error code's HTTP status (07 §1.6).
pub fn status(code: &str) -> u16 {
    match code {
        "invalid" => 400,
        "auth-required" => 401,
        "blocked" | "restricted" | "key-revoked" | "key-expired" | "future"
        | "challenge-required" | "refused" => 403,
        "not-found" => 404,
        "key-missing" | "conflict" => 409,
        "deleted" | "expired" => 410,
        "too-large" => 413,
        "unsupported" => 422,
        "rate-limited" => 429,
        _ => 500,
    }
}

pub fn object<const N: usize>(members: [(&str, Value); N]) -> Object {
    members
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

/// The body of an answer that refuses.
pub fn refusal(refusal: &Refusal) -> Value {
    let mut error = object([("code", refusal.code.into())]);
    if !refusal.message.is_empty() {
        error.insert("message".into(), refusal.message.clone().into());
    }
    match &refusal.with {
        With::Nothing | With::RetryAfter(_) => {}
        With::Key(key) => drop(error.insert("key".into(), key.clone().into())),
        With::Current(id) => drop(error.insert("current".into(), id.clone().into())),
        With::Work(id, bits) => {
            let work = object([
                ("type", "work".into()),
                ("alg", "hashwx".into()),
                ("id", id.clone().into()),
                ("bits", Value::Integer(*bits)),
            ]);
            error.insert("challenges".into(), Value::Array(vec![work.into()]));
        }
    }
    object([("error", error.into())]).into()
}

/// What a failure is told as: never what failed, which is for the log.
pub fn told(fail: &Fail) -> Refusal {
    match fail {
        Fail::Refused(refusal) => (**refusal).clone(),
        Fail::Failed(_) => Refusal {
            code: "failed",
            message: "the relay failed: try again later".into(),
            with: With::Nothing,
        },
    }
}

/// The answer to a request to publish or schedule a record (07 §2, §7.1).
pub fn taken(id: &str, unindexed: Option<Value>, out: &Result<Taken>) -> (u16, Value) {
    let mut body = object([("id", id.into())]);
    if let Some(unindexed) = unindexed {
        body.insert("unindexed".into(), unindexed);
    }
    let status = match out {
        Ok(Taken::Stored { current }) => {
            if let Some(current) = current {
                body.insert("current".into(), current.clone().into());
            }
            201
        }
        Ok(Taken::Fit) => 201,
        Ok(Taken::Passed) => 202,
        Ok(Taken::Duplicate) => {
            body.insert("duplicate".into(), Value::Bool(true));
            200
        }
        Err(fail) => {
            let told = told(fail);
            return (self::status(told.code), refusal(&told));
        }
    };
    (status, body.into())
}
