use super::*;
use crate::apt::fetch::Fetcher;
use crate::apt::tests::{Reply, Server};

#[test]
fn routes() {
    let proxies = Proxies {
        http: "proxy:3128".into(),
        https: "socks5://proxy".into(),
        none:
            "example.com, .example.org,10.0.0.0/8,192.0.2.1,example.net:8080,*.example.edu,fd00::/8"
                .into(),
    };
    for (url, direct) in [
        ("http://localhost/", true),
        ("http://127.0.0.1/", true),
        ("http://[::1]/", true),
        ("http://example.com/", true),
        ("http://a.EXAMPLE.com/", true),
        ("http://badexample.com/", false),
        ("http://example.org/", false),
        ("http://a.example.org/", true),
        ("http://10.1.2.3/", true),
        ("http://11.1.2.3/", false),
        ("http://192.0.2.1:99/", true),
        ("http://[fd12::1]/", true),
        ("http://[fe80::1]/", false),
        ("http://example.net/", false),
        ("http://example.net:8080/", true),
        ("http://a.example.edu/", true),
    ] {
        let route = proxies.route(&Url::parse(url).unwrap()).unwrap();
        assert_eq!(
            route == Route::Direct { https: false },
            direct,
            "{url}: {route:?}"
        );
    }
    let route = |url| proxies.route(&Url::parse(url).unwrap()).unwrap();
    assert_eq!(
        route("http://a/"),
        Route::Forward {
            proxy: "http://proxy:3128".into()
        }
    );
    assert_eq!(
        route("https://a/"),
        Route::Tunnel {
            https: true,
            proxy: "socks5h://proxy".into()
        }
    );
    let all = Proxies {
        none: "*".into(),
        ..proxies.clone()
    };
    assert_eq!(
        all.route(&Url::parse("https://a").unwrap()).unwrap(),
        Route::Direct { https: true }
    );
}

#[test]
fn forwards() {
    let server = Server::new(|request, _| Reply::ok(&request.head));
    let fetcher = Fetcher {
        proxies: Proxies {
            http: server.url.replace("://", "://me:secret@"),
            ..Proxies::default()
        },
        ..Fetcher::default()
    };
    for _ in 0..2 {
        let got =
            String::from_utf8(fetcher.get("http://repo.invalid:81/a?b", None).unwrap()).unwrap();
        assert!(
            got.starts_with("GET http://repo.invalid:81/a?b HTTP/1.1\r\n"),
            "{got}"
        );
        let got = got.to_lowercase();
        assert!(
            got.contains("proxy-authorization: basic bwu6c2vjcmv0\r\n"),
            "{got}"
        );
        assert!(got.contains("host: repo.invalid:81\r\n"), "{got}");
    }
}
