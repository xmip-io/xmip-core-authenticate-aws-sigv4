#![forbid(unsafe_code)]
// A Party's bytes and text are read here: every offset, length and index is
// checked and refused when it does not fit, never wrapped or a panic.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Authenticate by AWS Signature Version 4: what a request to an AWS
//! service carries to prove who sent it, both sides.
//!
//! The steps AWS documents, in order: a canonical form of the request, a
//! string to sign naming the moment and the scope, a signing key derived
//! from the secret through four HMACs, and the signature. Both sides are
//! here: a Party's access key presented on what a Location sends
//! ([`SigV4Presenter`]), and a far end's request read into a claim
//! ([`SigV4Inward`]) that the gates check against the keys they hold
//! ([`SigV4Authenticator`]).
//!
//! ```text
//! lib.rs      the scope, the canonical request, the string to sign, the
//!             signing key and the payload hash: what both sides compute
//! present.rs  outward: a request signed (authenticate::present)
//! admit.rs    inward: a far end's request, its claim for the gates
//!             (authenticate::admit), and the gate that checks the claim
//! ```
//!
//! **What a transport keeps.** A request reaches the presenter, and a far
//! end's request this module, as one challenge (`net::http::signing`): the
//! scope's line, `<region>/<service>`, then the head as it travels, which
//! carries `x-amz-date`, then the body where the request holds it. A body
//! sent as it is read is signed by the hash `x-amz-content-sha256` carries,
//! which S3 asks for and the aws-s3 technology writes; the Query API's
//! services sign the body they hold. The date and the payload hash are the
//! protocol's headers, which the technology writes; the signature alone is
//! this module's, every header the request carries signed but its framing.
//!
//! The mechanism's computation in its own module (the owner, 2026-12-04:
//! *Each authentication should be in its module aka repo*), declared here
//! ([`mechanism`]). aws-s3 and aws-sqs each carried it until 2026-09-14,
//! the http technology until 2026-09-22 and the aws transport until
//! 2026-12-04.
//!
//! A signature is compared by the HMAC's own check, which takes the same
//! time however far the two agree.

pub mod admit;
pub mod present;

pub use admit::{SigV4Authenticator, SigV4Inward};
pub use present::SigV4Presenter;

use std::borrow::Cow;

use authenticate::AuthenticateError;
use authenticate::zeroed::Zeroizing;
use codec::digest::{HmacSha256, Sha256, hmac_sha256, sha256};
use codec::hex;
use codec::percent::encode;
use net::http::Request;
use xcore::{Assurance, IdentityClass, Layer, Mechanism};

/// The algorithm a signature names, and the scheme its `Authorization`
/// opens with.
pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// The header the moment a request is signed at travels in.
pub const DATE_HEADER: &str = "x-amz-date";

/// The header a service that asks for it — S3 — takes the payload hash in.
pub const PAYLOAD_HEADER: &str = "x-amz-content-sha256";

/// The headers that frame a request, which its writer sets and nothing
/// signs: the signature covers what the request says, not how it travels.
const FRAMING: [&str; 3] = ["authorization", "content-length", "transfer-encoding"];

/// The mechanism, declared by this module, which implements it: a secret
/// access key both sides hold, proved by whoever sends the request.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "aws-sigv4",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// The region and service a request is signed for, as a challenge's scope
/// line names them: `eu-north-1/sqs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub region: String,
    pub service: String,
}

impl Scope {
    /// For `service` — `s3`, `sqs`, `sns`, `kinesis` — in `region`.
    #[must_use]
    pub fn new(region: &str, service: &str) -> Self {
        Self {
            region: region.to_string(),
            service: service.to_string(),
        }
    }

    /// The scope's line in a challenge: `eu-north-1/sqs`.
    #[must_use]
    pub fn line(&self) -> String {
        format!("{}/{}", self.region, self.service)
    }

    /// The scope a challenge's `line` names.
    ///
    /// # Errors
    ///
    /// Where it is not a region and a service.
    pub fn read(line: &str) -> Result<Self, AuthenticateError> {
        match line.split_once('/') {
            Some((region, service))
                if !region.is_empty() && !service.is_empty() && !service.contains('/') =>
            {
                Ok(Self::new(region, service))
            }
            _ => Err(AuthenticateError::new(format!(
                "a Signature Version 4 scope is a region and a service, and '{line}' is not"
            ))),
        }
    }

    /// The credential scope on `date`, `YYYYMMDD`:
    /// `20130524/us-east-1/s3/aws4_request`.
    #[must_use]
    pub fn on(&self, date: &str) -> String {
        format!("{date}/{}/{}/aws4_request", self.region, self.service)
    }
}

/// What one request signs: its credential scope, the headers it signs and
/// the string to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// `20130524/us-east-1/s3/aws4_request`.
    pub credential_scope: String,
    /// The signed headers' names, lowercase, sorted, joined by `;`.
    pub headers: String,
    /// The algorithm, the moment, the credential scope and the canonical
    /// request's hash, a line each.
    pub to_sign: String,
}

impl Signed {
    /// What `request` signs under `scope`, its payload hash `payload`:
    /// the headers `headers` names, or, where it names none, every header
    /// the request carries but its framing.
    ///
    /// # Errors
    ///
    /// Where the request carries no `x-amz-date`.
    pub fn of(
        request: &Request,
        scope: &Scope,
        headers: Option<&str>,
        payload: &str,
    ) -> Result<Self, AuthenticateError> {
        let at = request
            .header_value(DATE_HEADER)
            .ok_or_else(|| AuthenticateError::new("a request with no x-amz-date"))?;
        let headers = headers.map_or_else(|| signed_headers(&request.headers), str::to_string);
        let credential_scope = scope.on(at.get(..8).unwrap_or(at));
        let canonical = canonical(request, &headers, payload);
        let to_sign = format!(
            "{ALGORITHM}\n{at}\n{credential_scope}\n{}",
            hex::encode(&sha256(canonical.as_bytes()))
        );
        Ok(Self {
            credential_scope,
            headers,
            to_sign,
        })
    }

    /// The `Authorization` value `access_key` signs it with, under the
    /// secret access key `secret`.
    #[must_use]
    pub fn authorization(&self, access_key: &str, secret: &str) -> String {
        let signature = hex::encode(&mac(secret, &self.credential_scope, &self.to_sign).finish());
        format!(
            "{ALGORITHM} Credential={access_key}/{}, SignedHeaders={}, Signature={signature}",
            self.credential_scope, self.headers
        )
    }
}

/// The HMAC under the signing key `secret` derives for `credential_scope`,
/// over `to_sign`: finished it is the signature, and its check compares one
/// in constant time. The seed and each key derived on the way are
/// overwritten as they are dropped, as the secret they come from is.
#[must_use]
pub fn mac(secret: &str, credential_scope: &str, to_sign: &str) -> HmacSha256 {
    let mut seed = Zeroizing::new(Vec::with_capacity(secret.len().saturating_add(4)));
    seed.extend_from_slice(b"AWS4");
    seed.extend_from_slice(secret.as_bytes());
    let mut steps = credential_scope.split('/');
    let date = steps.next().unwrap_or_default();
    let first = Zeroizing::new(hmac_sha256(seed.as_slice(), date.as_bytes()));
    let key = steps.fold(first, |key, step| {
        Zeroizing::new(hmac_sha256(key.as_slice(), step.as_bytes()))
    });
    let mut mac = HmacSha256::new(key.as_slice());
    mac.update(to_sign.as_bytes());
    mac
}

/// The canonical request: method, path, sorted query, the signed headers
/// with their values, the list of their names, and the payload hash.
#[must_use]
pub fn canonical(request: &Request, signed: &str, payload_hash: &str) -> String {
    let mut query: Vec<String> = request
        .query
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name, false), encode(value, false)))
        .collect();
    query.sort();
    let mut canonical = format!(
        "{}\n{}\n{}\n",
        request.method,
        request.path,
        query.join("&")
    );
    for name in signed.split(';') {
        canonical.push_str(name);
        canonical.push(':');
        let value = request.header_value(name).unwrap_or("");
        for (at, word) in value.split_whitespace().enumerate() {
            if at > 0 {
                canonical.push(' ');
            }
            canonical.push_str(word);
        }
        canonical.push('\n');
    }
    canonical.push('\n');
    canonical.push_str(signed);
    canonical.push('\n');
    canonical.push_str(payload_hash);
    canonical
}

/// The payload hash `request` signs, its body `length` bytes long: the one
/// `x-amz-content-sha256` carries, held to the body where the body is held,
/// or else the held body's.
///
/// # Errors
///
/// Where the carried hash is not the held body's, or the body is sent as it
/// is read and no hash is carried to sign it by.
pub fn payload_of(request: &Request, length: u64) -> Result<Cow<'_, str>, AuthenticateError> {
    let held = request.body.len() as u64 == length;
    match request.header_value(PAYLOAD_HEADER) {
        Some(carried) if held && carried != payload_hash(&request.body) => Err(
            AuthenticateError::new("a payload hash the body does not match"),
        ),
        Some(carried) => Ok(Cow::Borrowed(carried)),
        None if held => Ok(Cow::Owned(payload_hash(&request.body))),
        None => Err(AuthenticateError::new(format!(
            "a body of {length} bytes sent as it is read, and no x-amz-content-sha256 to sign \
             it by"
        ))),
    }
}

/// The payload hash Signature Version 4 signs: the hex SHA-256 of `body`.
#[must_use]
pub fn payload_hash(body: &[u8]) -> String {
    hex::encode(&sha256(body))
}

/// The payload hash taken in as a body is written on, a piece at a time
/// and never held: the first of the two reads of a Message a send that
/// signs its payload makes, the second sending it (open problem 38,
/// 2026-12-02).
#[derive(Debug, Default)]
pub struct PayloadHash(Sha256);

impl PayloadHash {
    /// A hash of nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The hash of everything written, as [`payload_hash`] writes it.
    #[must_use]
    pub fn finish(self) -> String {
        hex::encode(&self.0.finish())
    }
}

impl std::io::Write for PayloadHash {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The signed headers' names: every header but the framing, lowercase,
/// sorted, once each.
fn signed_headers(headers: &[(String, String)]) -> String {
    let mut names: Vec<String> = headers
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .filter(|name| !FRAMING.contains(&name.as_str()))
        .collect();
    names.sort();
    names.dedup();
    names.join(";")
}

/// An `Authorization` value's credential, signed headers and signature.
fn parts(authorization: &str) -> Result<(&str, &str, &str), AuthenticateError> {
    let rest = authorization.strip_prefix(ALGORITHM).ok_or_else(|| {
        AuthenticateError::new("an Authorization that is not Signature Version 4")
    })?;
    let mut credential = None;
    let mut signed = None;
    let mut signature = None;
    for part in rest.split(',') {
        match part.trim().split_once('=') {
            Some(("Credential", value)) => credential = Some(value),
            Some(("SignedHeaders", value)) => signed = Some(value),
            Some(("Signature", value)) => signature = Some(value),
            _ => {}
        }
    }
    match (credential, signed, signature) {
        (Some(credential), Some(signed), Some(signature)) => Ok((credential, signed, signature)),
        _ => Err(AuthenticateError::new(
            "an Authorization missing one of its three parts",
        )),
    }
}

#[cfg(test)]
mod tests;
