//! The outward side: a request a Location sends signed with the access key
//! a Party holds (ADR-0019 clause 3, amendment 2026-12-04), in this module,
//! which checks a signature inward.
//!
//! The identity's value is the access key ID and its secret the secret
//! access key. The challenge is the request as `net::http::signing` writes
//! it, under the scope its technology names, `<region>/<service>`; what is
//! said is the `Authorization` value, `AWS4-HMAC-SHA256 Credential=…`. A
//! request is signed whatever protects the channel: the secret never
//! travels, and what the signature covers does not change on the way.

use authenticate::AuthenticateError;
use authenticate::present::{Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step};
use xcore::{Mechanism, Secret, SecretKind};

use crate::{ALGORITHM, Scope, Signed, payload_of};

/// HTTP's `Authorization: AWS4-HMAC-SHA256`.
pub const AUTHORIZATION: Form = Form::new(Frame::Authorization, ALGORITHM);

/// A Party's `aws-sigv4` identity, its value the access key ID and its
/// secret the secret access key, signing each request it is handed.
#[derive(Clone, Copy, Debug, Default)]
pub struct SigV4Presenter;

impl Presenter for SigV4Presenter {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn forms(&self) -> &'static [Form] {
        &[AUTHORIZATION]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != AUTHORIZATION {
            return Err(authenticate::present::unpresented(&self.mechanism(), form));
        }
        identity.held(SecretKind::Password, "aws-sigv4")?;
        if identity.value.is_empty() {
            return Err(AuthenticateError::new(format!(
                "Signature Version 4 names the access key a request is signed with, and the \
                 secret '{}' is presented for none",
                identity.secret.name()
            )));
        }
        Ok(Box::new(Signing {
            access_key: identity.value.to_string(),
            secret: Some(identity.secret.clone()),
        }))
    }
}

/// One request's signature, its secret dropped once it is made.
struct Signing {
    access_key: String,
    secret: Option<Secret>,
}

impl Exchange for Signing {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        let Some(secret) = self.secret.take() else {
            return Ok(Step::Done);
        };
        let signing = net::http::signing::read(challenge)
            .map_err(|failure| AuthenticateError::new(failure.message))?;
        let scope = Scope::read(&signing.scope)?;
        let payload = payload_of(&signing.request, signing.length())?;
        let signed = Signed::of(&signing.request, &scope, None, &payload)?;
        Ok(Step::Send(Said::from(
            signed.authorization(&self.access_key, secret.text()),
        )))
    }
}
