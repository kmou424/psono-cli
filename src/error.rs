use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("missing credential: {0}")]
    MissingCredential(&'static str),
    #[error("could not decrypt {0}")]
    Decrypt(&'static str),
    #[error("could not encrypt payload")]
    Encrypt,
    #[error("{0} request failed")]
    Request(&'static str),
    #[error("{0} request returned HTTP {1}")]
    Http(&'static str, reqwest::StatusCode),
    #[error(
        "{0} was rejected (HTTP {1}); verify the request and use a write-enabled API key or account with write access to the datastore/share"
    )]
    WriteRejected(&'static str, reqwest::StatusCode),
    #[error("no default password datastore found")]
    NoDatastore,
    #[error("entry not found")]
    NotFound,
    #[error("multiple entries match; use a secret ID:\n{0}")]
    Ambiguous(String),
    #[error("requested field is unavailable for this entry")]
    MissingField,
    #[error("datastore contains a cyclic share reference")]
    ShareCycle,
    #[error("datastore nesting limit exceeded")]
    TreeDepth,
    #[error(
        "vault tree changed while preparing the write; inspect the current tree before retrying"
    )]
    TreeChanged,
}
