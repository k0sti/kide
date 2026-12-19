//! Errors for Kide Spaces, preserving Kide §4.4 distinctions: `NotFound`,
//! `Unavailable` and `Corrupt` are never merged, and a missing or unreachable
//! object is never treated as a deletion.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    NotFound(String),
    Unavailable(String),
    Corrupt(String),
    Denied(String),
    Invalid(String),
    Conflict(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::Unavailable(m) => write!(f, "unavailable: {m}"),
            Error::Corrupt(m) => write!(f, "corrupt: {m}"),
            Error::Denied(m) => write!(f, "denied: {m}"),
            Error::Invalid(m) => write!(f, "invalid: {m}"),
            Error::Conflict(m) => write!(f, "conflict: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<kide::Error> for Error {
    fn from(e: kide::Error) -> Self {
        match e {
            kide::Error::NotFound(id) => Error::NotFound(id.to_hex()),
            kide::Error::Unavailable(m) => Error::Unavailable(m),
            kide::Error::Corrupt(id) => Error::Corrupt(id.to_hex()),
            kide::Error::Invalid(m) => Error::Invalid(m),
            kide::Error::Io(m) => Error::Unavailable(format!("io: {m}")),
            other => Error::Invalid(other.to_string()),
        }
    }
}

pub(crate) fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Invalid(msg.into()))
}

pub(crate) fn denied<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Denied(msg.into()))
}

pub(crate) fn corrupt<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Corrupt(msg.into()))
}
