use std::assert_matches;
use std::sync::Arc;

use super::*;
use crate::secured::Kept;
use crate::{Channel, Frame};

#[test]
fn whose_it_is_is_said_in_words() {
    assert_eq!(Whose::Location.to_string(), "the Location's own secret");
    assert_eq!(
        Whose::Party("partner-x".into()).to_string(),
        "the Party 'partner-x'"
    );
    assert_eq!(Whose::Xmip.to_string(), "Xmip's own certificate");
}

#[test]
fn each_frame_holds_its_kind_of_secret() {
    assert_eq!(kind_in(Frame::Ssh), SecretKind::Key);
    assert_eq!(kind_in(Frame::Certificate), SecretKind::Certificate);
    for frame in [Frame::Login, Frame::Sasl, Frame::Authorization, Frame::Key] {
        assert_eq!(kind_in(frame), SecretKind::Password, "{frame}");
    }
}

#[test]
fn a_partys_login_goes_out_for_the_user_it_names() {
    let kept = Arc::new(Kept::default());
    let value = Kept::drawn();
    kept.set("partner-x.login", SecretKind::Password, &value);
    let presenting = kept.party("partner-x", &[(Frame::Login, "orders", "partner-x.login")]);
    assert_eq!(presenting.whose(), &Whose::Party("partner-x".into()));
    assert_matches!(presenting.certificate(), None);

    let login = Login::new("built", "");
    let presented = logged_in(&login, Some(&presenting), &Channel::clear(), "ftp").expect("set");
    assert_eq!(
        (presented.user.as_str(), presented.password.as_str()),
        ("orders", &*value)
    );
    assert_eq!(
        holder_of(&presenting, "", "the password of the user", "user").expect("named"),
        "orders"
    );
    let (held, form) = presenting.framed(Frame::Login).expect("a login");
    let said = held
        .said(form, "built", &Channel::clear(), "ftp")
        .expect("said");
    assert_eq!(said.bytes(), value.as_bytes());
}

#[test]
fn a_certificate_and_a_login_are_each_presented_in_their_frame() {
    let kept = Arc::new(Kept::default());
    kept.set("partner-x.pem", SecretKind::Certificate, PEM);
    kept.set("partner-x.login", SecretKind::Password, "unused");
    let presenting = kept.party(
        "partner-x",
        &[
            (Frame::Certificate, "CN=partner-x", "partner-x.pem"),
            (Frame::Login, "orders", "partner-x.login"),
        ],
    );
    let certificate = presenting.certificate().expect("a certificate");
    assert_eq!(certificate.value(), Some("CN=partner-x"));
    let pem = certificate
        .text(SecretKind::Certificate, "mysql")
        .expect("held");
    assert_eq!(pem, PEM);
    let password = presenting.password().expect("a password");
    assert_eq!(password.value(), Some("orders"));
    assert_matches!(presenting.framed(Frame::Sasl), None);
}

#[test]
fn a_form_the_far_side_offers_is_chosen_in_the_holders_order() {
    let kept = Arc::new(Kept::default());
    let presenting = kept.party(
        "partner-x",
        &[
            (Frame::Plugin, "orders", "partner-x.one"),
            (Frame::Sasl, "orders", "partner-x.two"),
        ],
    );
    let (held, form) = presenting
        .offered(Frame::Sasl, &["PLAIN", "STAND-IN"])
        .expect("offered");
    assert_eq!(held.secured().name().as_str(), "partner-x.two");
    assert_eq!(form.name, "STAND-IN");
    assert_matches!(presenting.offered(Frame::Sasl, &["PLAIN"]), None);
    assert_matches!(presenting.offered(Frame::Plugin, &["stand_in"]), Some(_));
}

#[test]
fn a_secret_of_another_kind_or_a_form_not_held_is_refused_in_words() {
    let kept = Arc::new(Kept::default());
    kept.set("partner-x.key", SecretKind::Password, "not a key");
    let presenting = kept.party("partner-x", &[(Frame::Ssh, "orders", "partner-x.key")]);
    let (held, form) = presenting.framed(Frame::Ssh).expect("a key");
    let wrong = held
        .said(form, "", &Channel::protected(), "sftp")
        .expect_err("a password");
    assert!(!wrong.retryable, "{wrong}");
    assert!(
        wrong
            .message
            .contains("is a password, and sftp presents a key"),
        "{wrong}"
    );
    assert!(
        !wrong.message.contains("not a key"),
        "never the secret: {wrong}"
    );

    let elsewhere = crate::stand_in::StandIn::new(Frame::Login).form();
    let refused = held
        .exchange(elsewhere, "", &Channel::protected(), "sftp")
        .err()
        .expect("not held");
    assert!(
        refused
            .message
            .contains("'partner-x.key' does not go out in a login"),
        "{refused}"
    );
}

/// SSH's way with the Location's own secret: a key goes out in public key
/// authentication, a password in a login, the secret read once to know
/// which; a certificate in neither.
#[test]
fn the_locations_own_secret_goes_out_in_the_form_its_kind_takes() {
    let kept = Arc::new(Kept::default());
    let by = |frame: Frame| -> By {
        let stand_in = crate::stand_in::StandIn::new(frame);
        (Arc::new(stand_in), stand_in.form())
    };
    let own = Presenting::own(
        kept.secured("partner-x.own"),
        vec![by(Frame::Ssh), by(Frame::Login)],
    );
    let held = own.first();
    let channel = Channel::protected();

    let password = Kept::drawn();
    kept.set("partner-x.own", SecretKind::Password, &password);
    let (form, exchange) = held
        .exchange_held("orders", &channel, "sftp")
        .expect("a login");
    assert_eq!(form.frame, Frame::Login);
    let said = held
        .said_text_by(form, exchange, "sftp")
        .expect("a password");
    assert_eq!(said, password);

    kept.set("partner-x.own", SecretKind::Key, KEY);
    let (form, mut exchange) = held
        .exchange_held("orders", &channel, "sftp")
        .expect("a key");
    assert_eq!(form.frame, Frame::Ssh);
    assert_matches!(exchange.step(&[]), Ok(crate::Step::Send(_)));

    kept.set("partner-x.own", SecretKind::Certificate, PEM);
    let refused = held
        .exchange_held("orders", &channel, "sftp")
        .err()
        .expect("neither");
    assert!(
        refused
            .message
            .contains("'partner-x.own' is a certificate, and sftp presents a key"),
        "{refused}"
    );
}

#[test]
fn xmips_own_certificate_is_the_nodes() {
    let kept = Arc::new(Kept::default());
    kept.set("node.pem", SecretKind::Certificate, PEM);
    let node = Kept::drawn();
    let presenting = kept.xmip(&node, "node.pem");
    assert_eq!(presenting.whose(), &Whose::Xmip);
    let certificate = presenting.certificate().expect("held");
    assert_eq!(certificate.value(), Some(node.as_str()));
    assert_matches!(presenting.password(), None);
    let mechanism = certificate.mechanism().expect("presented by one");
    assert_eq!(mechanism, crate::stand_in::mechanism());
}

#[test]
fn the_locations_own_secret_is_read_as_it_is_and_never_as_a_certificate() {
    let kept = Arc::new(Kept::default());
    let own = kept.presenting("partner-x");
    assert_eq!(own.whose(), &Whose::Location);
    assert_matches!(own.first().mechanism(), None);
    assert_eq!(own.first().forms(), Vec::<Form>::new());
    assert_matches!(own.password(), Some(_));
    assert_matches!(own.certificate(), None);
    assert_matches!(own.of_kind(SecretKind::Certificate), None);

    let refused = login_for(None, &own, "user").expect_err("no user named");
    assert!(
        refused
            .message
            .contains("the password of the user the \"user\" setting names"),
        "{refused}"
    );
    let login = Login::new("orders", "");
    assert_eq!(
        login_for(Some(login.clone()), &own, "user").expect("named"),
        Some(login)
    );
}

#[test]
fn nothing_handed_presents_what_was_built() {
    let login = Login::new("orders", "built");
    assert_eq!(
        logged_in(&login, None, &Channel::clear(), "ftp").expect("as built"),
        login
    );
    assert_eq!(
        presented(None, "built", "aws-s3").expect("as built"),
        "built"
    );
}

/// A certificate's shape, enough for a secret of that kind: never one a
/// handshake reads.
const PEM: &str = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n\
                   -----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";

/// A key's shape, enough for a secret of that kind: never one that signs.
const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nAA==\n-----END OPENSSH PRIVATE KEY-----\n";
