use std::assert_matches;
use std::sync::Arc;

use super::*;
use authenticate::admit::{Admit, Answer, Gated, Inward, Opening, Proving};
use authenticate::present::{Channel, Identity, Presenter, Step};
use net::http::signing::challenge;
use present::AUTHORIZATION;
use xcore::{Secret, SecretKind, SecretName};

/// The moment a test request is signed at, as `x-amz-date` writes it.
const AT: &str = "20260910T120000Z";

fn secret(value: &str) -> Secret {
    let name = SecretName::new("party-x.aws").expect("the secret's name should be valid");
    Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
        .expect("the key should make a secret")
}

/// `request` as the presenter signs it under `scope` for `access_key`, its
/// body held.
fn signed(request: Request, scope: &str, access_key: &str, key: &str) -> Request {
    let held = secret(key);
    let length = request.body.len() as u64;
    let challenge =
        challenge(scope, &request, length).expect("the request should be written as a challenge");
    let mut exchange = SigV4Presenter
        .present(
            Identity::new(access_key, &held),
            AUTHORIZATION,
            &Channel::clear(),
        )
        .expect("the access key should be presented");
    let Step::Send(said) = exchange
        .step(&challenge)
        .expect("the request should be signed")
    else {
        panic!("a signature");
    };
    assert_matches!(exchange.step(&[]), Ok(Step::Done), "said once");
    assert!(!format!("{said:?}").contains("Signature"), "never printed");
    request.header(
        "Authorization",
        said.text().expect("the Authorization value should be text"),
    )
}

/// What a far end answering for `scope`, holding `AKID`'s key `secret`,
/// answers `request`, its body `length` bytes.
fn answered(request: &Request, length: u64, scope: &str) -> Answer {
    let gate = Proving(vec![Arc::new(
        SigV4Authenticator::new().holding("AKID", secret("secret")),
    )]);
    let inward: Vec<Arc<dyn Inward>> = vec![Arc::new(SigV4Inward)];
    let admit = Gated::new(inward, Arc::new(gate));
    let challenge =
        challenge(scope, request, length).expect("the request should be written as a challenge");
    admit
        .exchange(ALGORITHM, &Opening::on(Channel::clear()))
        .expect("Signature Version 4 should be offered")
        .step(&challenge)
}

fn admitted(answer: &Answer) -> bool {
    matches!(answer, Answer::Admitted { user, .. } if user == "AKID")
}

#[test]
fn the_mechanism_is_declared_here_as_a_shared_secret_that_authenticates() {
    let declared = mechanism();
    assert_eq!(declared.name(), "aws-sigv4");
    assert_eq!(declared.module(), "xmip-core-authenticate-aws-sigv4");
    assert_eq!(declared.class(), IdentityClass::SharedSecret);
    assert_eq!(declared.layer(), Layer::Transport);
    assert!(declared.authenticates());
}

/// AWS's own worked example, "GET Object" in the Signature Version 4
/// signing examples for S3.
#[test]
fn the_documented_s3_example_signs_as_aws_says_it_does() {
    let request = Request::new("GET", "/test.txt")
        .header("Host", "examplebucket.s3.amazonaws.com")
        .header("Range", "bytes=0-9")
        .header(PAYLOAD_HEADER, &payload_hash(b""))
        .header(DATE_HEADER, "20130524T000000Z");
    let sent = signed(
        request,
        "us-east-1/s3",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    );
    let authorization = sent
        .header_value("authorization")
        .expect("the request should be signed");
    assert!(authorization.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
    assert!(
        authorization.ends_with(
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        ),
        "{authorization}"
    );
}

/// AWS's own worked example for the Query API: IAM `ListUsers`, in
/// "Create a signed AWS API request".
#[test]
fn the_documented_query_example_signs_as_aws_says_it_does() {
    let request = Request::new("GET", "/")
        .query("Action", "ListUsers")
        .query("Version", "2010-05-08")
        .header("Host", "iam.amazonaws.com")
        .header(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .header(DATE_HEADER, "20150830T123600Z");
    let sent = signed(
        request,
        "us-east-1/iam",
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    );
    assert_eq!(
        sent.header_value("authorization"),
        Some(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        )
    );
}

#[test]
fn a_far_end_admits_a_signed_request_and_refuses_one_tampered_or_signed_elsewhere() {
    let request = Request::new("POST", "/123456789012/orders")
        .query("x", "1")
        .header("Host", "127.0.0.1:9000")
        .header(DATE_HEADER, AT)
        .body(b"Action=SendMessage&MessageBody=UNA");
    let sent = signed(request, "eu-north-1/sqs", "AKID", "secret");
    let length = sent.body.len() as u64;
    assert!(admitted(&answered(&sent, length, "eu-north-1/sqs")));
    let refused = |request: &Request, scope: &str| {
        assert_matches!(
            answered(request, request.body.len() as u64, scope),
            Answer::Refused(_)
        );
    };
    let mut tampered = sent.clone();
    tampered.body = b"Action=SendMessage&MessageBody=UNB".to_vec();
    refused(&tampered, "eu-north-1/sqs");
    let mut tampered = sent.clone();
    tampered.path = "/123456789012/other".to_string();
    refused(&tampered, "eu-north-1/sqs");
    let mut tampered = sent.clone();
    tampered.query.push(("y".to_string(), "2".to_string()));
    refused(&tampered, "eu-north-1/sqs");
    refused(&sent, "eu-north-1/sns");
    refused(&sent, "us-east-1/sqs");
    let unsigned = Request::new("POST", "/").header(DATE_HEADER, AT);
    refused(
        &signed(unsigned.clone(), "eu-north-1/sqs", "AKID", "other"),
        "eu-north-1/sqs",
    );
    refused(
        &signed(unsigned.clone(), "eu-north-1/sqs", "OTHER", "secret"),
        "eu-north-1/sqs",
    );
    refused(&unsigned, "eu-north-1/sqs");
    refused(
        &unsigned.header("Authorization", "Basic x"),
        "eu-north-1/sqs",
    );
}

#[test]
fn a_body_sent_as_it_is_read_is_signed_by_the_hash_its_head_carries() {
    // Open problem 38, 2026-12-02: the Message is read once to hash it
    // and once to send it, never held.
    let bytes = b"UNA:+.? 'UNB+UNOC:3".repeat(1000);
    let mut hashing = PayloadHash::new();
    std::io::copy(&mut &bytes[..], &mut hashing)
        .expect("the request should be written as a challenge");
    let payload = hashing.finish();
    assert_eq!(payload, payload_hash(&bytes));
    let length = bytes.len() as u64;
    let head = Request::new("PUT", "/b/k")
        .header(DATE_HEADER, AT)
        .header(PAYLOAD_HEADER, &payload);
    let key = secret("secret");
    let mut exchange = SigV4Presenter
        .present(
            Identity::new("AKID", &key),
            AUTHORIZATION,
            &Channel::clear(),
        )
        .expect("the access key should be presented");
    let challenge = challenge("eu-north-1/s3", &head, length)
        .expect("the request should be written as a challenge");
    let Step::Send(said) = exchange
        .step(&challenge)
        .expect("the request should be signed")
    else {
        panic!("a signature");
    };
    let sent = head.header(
        "Authorization",
        said.text().expect("the Authorization value should be text"),
    );
    assert!(
        admitted(&answered(&sent, length, "eu-north-1/s3")),
        "its head alone"
    );
    let mut arrived = sent;
    arrived.body.clone_from(&bytes);
    assert!(
        admitted(&answered(&arrived, length, "eu-north-1/s3")),
        "its body arrived"
    );
    *arrived
        .body
        .first_mut()
        .expect("the body should hold bytes") = b'X';
    assert_matches!(
        answered(&arrived, length, "eu-north-1/s3"),
        Answer::Refused(why) if why.contains("payload hash")
    );
    let bare = Request::new("PUT", "/b/k").header(DATE_HEADER, AT);
    let mut exchange = SigV4Presenter
        .present(
            Identity::new("AKID", &key),
            AUTHORIZATION,
            &Channel::clear(),
        )
        .expect("the access key should be presented");
    let unhashed = exchange
        .step(
            &net::http::signing::challenge("eu-north-1/s3", &bare, length)
                .expect("the request should be written as a challenge"),
        )
        .expect_err("a body sent as it is read with no hash to sign by should be refused");
    assert!(
        unhashed.message.contains("x-amz-content-sha256"),
        "{unhashed}"
    );
}

#[test]
fn an_identity_the_presenter_cannot_sign_with_is_refused_and_no_secret_printed() {
    let held = secret("wJalrXUtnFEMI");
    let nobody = SigV4Presenter
        .present(Identity::new("", &held), AUTHORIZATION, &Channel::clear())
        .err()
        .expect("a secret presented for no access key should be refused");
    assert!(nobody.message.contains("party-x.aws"), "{nobody}");
    assert!(!nobody.message.contains("wJalrXUtnFEMI"));
    let basic =
        authenticate::present::Form::new(authenticate::present::Frame::Authorization, "Basic");
    assert!(
        SigV4Presenter
            .present(Identity::new("AKID", &held), basic, &Channel::clear())
            .is_err()
    );
    let gate = SigV4Authenticator::new().holding("AKID", held);
    assert!(
        !format!("{gate:?}").contains("wJalrXUtnFEMI"),
        "never the secret"
    );
    assert!(Scope::read("eu-north-1").is_err());
    assert!(Scope::read("eu-north-1/sqs/more").is_err());
    assert_eq!(Scope::new("eu-north-1", "sqs").line(), "eu-north-1/sqs");
}
