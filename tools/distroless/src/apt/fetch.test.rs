use super::*;
use crate::apt::tests::{Reply, Server};
use crate::testutil::{TempDir, want_error};

fn fetcher() -> Fetcher {
    Fetcher {
        backoff: Duration::from_millis(1),
        ..Fetcher::default()
    }
}

#[test]
fn urls() {
    let url = Url::parse("HTTPS://me:a%40b@Example.com:8443/a?b#c").unwrap();
    assert_eq!(
        (url.scheme.as_str(), url.host.as_str(), url.port),
        ("https", "Example.com", Some(8443))
    );
    assert_eq!(url.user, Some(("me".into(), Some("a@b".into()))));
    assert_eq!(url.request(), "https://Example.com:8443/a?b");
    assert_eq!(
        Url::parse("http://[::1]:80/ä b").unwrap().request(),
        "http://[::1]:80/%C3%A4%20b"
    );
    for (target, want) in [
        ("https://b/x", "https://b/x"),
        ("//b/x", "http://b/x"),
        ("/x", "http://a:1/x"),
        ("x?y", "http://a:1/d/x?y"),
        ("?y", "http://a:1/d/e?y"),
    ] {
        assert_eq!(
            Url::parse("http://a:1/d/e?q")
                .unwrap()
                .join(target)
                .unwrap()
                .request(),
            want
        );
    }
    for (raw, want) in [
        ("http://a:x", "invalid port"),
        (
            "http://a:b@c:-1",
            r#"parse "http://a:xxxxx@c:-1": invalid port"#,
        ),
        ("http://a/%zz", "invalid URL escape"),
        ("http://a\n", "invalid control character"),
    ] {
        want_error(Url::parse(raw), want);
    }
}

#[test]
fn redacts() {
    for (raw, want) in [
        ("socks5://a:b@c/d:e@f", "socks5://a:xxxxx@c/d:e@f"),
        ("https://a:b@c@d", "https://a:xxxxx@d"),
        ("https://a@c/", "https://a@c/"),
        ("https://c/", "https://c/"),
    ] {
        assert_eq!(redact(raw), want);
    }
}

#[test]
fn get() {
    let server = Server::new(|request, n| match request.path() {
        "/flaky" if n < 3 => Reply::status(503),
        "/flaky" => Reply::ok("ok"),
        "/broken" => Reply::status(500),
        "/truncated" => Reply {
            length: Some(10),
            ..Reply::ok("ok")
        },
        "/forbidden" => Reply::status(403),
        "/login" => Reply::ok(request.login()),
        "/large" => Reply::ok([0; 100]),
        "/moved" => Reply::redirect("login"),
        "/loop" => Reply::redirect("/loop"),
        _ => Reply::status(404),
    });
    let login = Login {
        user: "me".into(),
        password: "secret".into(),
    };
    let f = Fetcher {
        netrc: HashMap::from([("127.0.0.1".into(), login)]),
        ..fetcher()
    };
    for (path, want, requests) in [
        ("/flaky", "ok", 3),
        ("/login", "me:secret", 1),
        ("/moved", "me:secret", 1),
    ] {
        let got = f.get(&format!("{}{path}", server.url), None).unwrap();
        assert_eq!(String::from_utf8(got).unwrap(), want);
        assert_eq!(server.count(path), requests, "{path}");
    }
    for (path, want, requests) in [
        ("/broken", "500 Internal Server Error", 4),
        ("/truncated", "unexpected EOF", 4),
        ("/forbidden", "403", 1),
        ("/missing", "not found", 1),
        ("/large", "larger than 10 bytes", 1),
        ("/loop", "10 redirects", 10),
    ] {
        want_error(f.get(&format!("{}{path}", server.url), Some(10)), want);
        assert_eq!(server.count(path), requests, "{path}");
    }

    let with_password = server.url.replace("://", "://user:hunter2@");
    let got = f.get(&format!("{with_password}/login"), None).unwrap();
    assert_eq!(got, b"user:hunter2");
    let e = f
        .get(&format!("{with_password}/missing"), None)
        .unwrap_err();
    assert!(e.not_found && !e.to_string().contains("hunter2"), "{e}");
}

#[test]
fn login_stays_with_its_server() {
    let other = Server::new(|request, _| Reply::ok(request.login()));
    let target = other.url.clone();
    let server = Server::new(move |_, _| Reply::redirect(&target));
    let url = server.url.replace("://", "://user:hunter2@");
    assert_eq!(fetcher().get(&url, None).unwrap(), b"");
}

#[test]
fn deadline() {
    let server = Server::new(|_, _| Reply::status(500));
    let expired = Fetcher {
        deadline: Some(Instant::now()),
        ..fetcher()
    };
    want_error(expired.get(&server.url, None), "deadline exceeded");
    assert_eq!(server.count("/"), 0);
}

#[test]
fn retry_wait() {
    fn check(now: Instant) {
        let mut f = Fetcher {
            backoff: Duration::from_secs(60),
            ..fetcher()
        };
        assert_eq!(f.retry_wait(1, now), Duration::from_secs(60));
        assert_eq!(f.retry_wait(3, now), Duration::from_secs(240));
        f.deadline = Some(now + Duration::from_secs(90));
        assert_eq!(f.retry_wait(1, now), Duration::from_secs(60));
        assert_eq!(f.retry_wait(3, now), Duration::from_secs(90));
        f.deadline = Some(now);
        assert_eq!(f.retry_wait(1, now), Duration::ZERO);
    }
    check(Instant::now());
}

#[test]
fn unsupported_urls() {
    want_error(fetcher().get("ftp://x/", None), "unsupported URL");
    let server = Server::new(|_, _| Reply::redirect("file:///etc/passwd"));
    want_error(fetcher().get(&server.url, None), "unsupported URL");
}

#[test]
fn netrc() {
    let got = parse_netrc(
        "# comment\nmachine one login a password b\nmachine two\n  login c\n  password d # e\nmacdef init\nmachine three login x password y\n\nmachine four account z login e password f\ndefault login anonymous password g\n",
    );
    let want = [("one", "a", "b"), ("two", "c", "d"), ("four", "e", "f")].map(
        |(machine, user, password)| {
            let login = Login {
                user: user.into(),
                password: password.into(),
            };
            (machine.to_string(), login)
        },
    );
    assert_eq!(got, HashMap::from(want));

    let dir = TempDir::new();
    let name = dir.write("netrc", "machine a login b password c\n");
    assert_eq!(load_netrc(Some(name.into())).unwrap()["a"].user, "b");
    assert!(
        load_netrc(Some(dir.path("missing").into()))
            .unwrap()
            .is_empty()
    );
}
