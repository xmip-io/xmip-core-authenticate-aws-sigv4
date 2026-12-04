//! The inward side: a far end's signed request read into a claim for the
//! gates (`authenticate::admit`), and the gate that checks the claim against
//! the secret access keys it holds.
//!
//! A far end hands the request in one step, as `net::http::signing` writes
//! it, under the scope it answers for. This module computes the string to
//! sign from the request itself, the client's `SignedHeaders` naming which
//! headers, and claims the access key ID with that string and the signature
//! as its proof; the gate derives the signing key from the secret it holds
//! for that ID and compares in constant time. A credential for another
//! region or service than the far end answers for is refused before any
//! key is looked at.

use std::collections::BTreeMap;
use std::fmt;

use authenticate::admit::{Claim, Claiming, Inward, Opening};
use authenticate::{AuthenticateError, Authenticator};
use codec::hex;
use context::Verified;
use identify::Presented;
use xcore::{Mechanism, Secret};

use crate::{ALGORITHM, Scope, Signed, mac, parts, payload_of};

/// The proof the string to sign rides under, computed by the far end.
pub const TO_SIGN: &str = "aws-sigv4.to-sign";

/// The proof the client's signature rides under, in hexadecimal.
pub const SIGNATURE: &str = "aws-sigv4.signature";

/// Signature Version 4's inward side: a request read into an `aws-sigv4`
/// claim.
#[derive(Clone, Copy, Debug, Default)]
pub struct SigV4Inward;

impl Inward for SigV4Inward {
    fn names(&self) -> &'static [&'static str] {
        &[ALGORITHM]
    }

    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>> {
        (name == ALGORITHM).then(|| {
            Box::new(Reading {
                named: opening.user.map(str::to_string),
            }) as Box<dyn Claiming>
        })
    }
}

/// One request, and the access key its protocol named before it, where it
/// named one.
struct Reading {
    named: Option<String>,
}

impl Claiming for Reading {
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError> {
        let signing = net::http::signing::read(response)
            .map_err(|failure| AuthenticateError::new(failure.message))?;
        let scope = Scope::read(&signing.scope)?;
        let request = &signing.request;
        let authorization = request
            .header_value("authorization")
            .ok_or_else(|| AuthenticateError::new("a request with no Authorization"))?;
        let (credential, headers, signature) = parts(authorization)?;
        let (access_key, credential_scope) = credential
            .split_once('/')
            .ok_or_else(|| AuthenticateError::new("a credential that names no access key"))?;
        if let Some(named) = self.named.as_deref().filter(|named| *named != access_key) {
            return Err(AuthenticateError::new(format!(
                "the request is signed by '{access_key}' where its protocol named '{named}'"
            )));
        }
        let payload = payload_of(request, signing.length())?;
        let signed = Signed::of(request, &scope, Some(headers), &payload)?;
        if signed.credential_scope != credential_scope {
            return Err(AuthenticateError::new(format!(
                "a credential for {credential_scope}, and the far end answers for {}",
                signed.credential_scope
            )));
        }
        Ok(Claim::Presented(
            Presented::passed(crate::mechanism(), access_key)
                .with_proof(TO_SIGN, signed.to_sign)
                .with_proof(SIGNATURE, signature),
        ))
    }
}

/// The gate: an `aws-sigv4` claim checked against the secret access key
/// held for its access key ID.
#[derive(Clone, Default)]
pub struct SigV4Authenticator {
    keys: BTreeMap<String, Secret>,
}

impl SigV4Authenticator {
    /// Holding no key yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, holding `secret` as the secret access key of `access_key`.
    #[must_use]
    pub fn holding(mut self, access_key: &str, secret: Secret) -> Self {
        self.keys.insert(access_key.to_string(), secret);
        self
    }
}

/// The access key IDs alone: a secret is never printed.
impl fmt::Debug for SigV4Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SigV4Authenticator")
            .field(&self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Authenticator for SigV4Authenticator {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        let name = presented.mechanism.name();
        if name != self.mechanism().name() {
            return Err(AuthenticateError::new(format!(
                "'{name}' is not a claim the aws-sigv4 verifier reads"
            )));
        }
        let proof = |which: &str| {
            presented.proof(which).ok_or_else(|| {
                AuthenticateError::new(format!(
                    "no '{which}' proof was presented with the access key '{}'",
                    presented.value
                ))
            })
        };
        let (to_sign, signature) = (proof(TO_SIGN)?, proof(SIGNATURE)?);
        let credential_scope = to_sign
            .lines()
            .nth(2)
            .ok_or_else(|| AuthenticateError::new("a string to sign with no credential scope"))?;
        let Some(secret) = self.keys.get(&presented.value) else {
            return Ok(Verified::Refused);
        };
        let Ok(given) = hex::decode(signature) else {
            return Ok(Verified::Refused);
        };
        Ok(
            if mac(secret.text(), credential_scope, to_sign).verify(&given) {
                Verified::Proven
            } else {
                Verified::Refused
            },
        )
    }
}
