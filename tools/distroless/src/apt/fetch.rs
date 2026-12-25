//! Downloads files.

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use base64::Engine;
use ureq::http::header::{AUTHORIZATION, LOCATION, USER_AGENT};
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::{Agent, Body, http::Response};

use super::proxy::{self, Proxies, Route};
use crate::util::{Context, Error, Result, quote, read_file};
use crate::{bail, err};

/// The parts of a URL that matter here.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Url {
    pub scheme: String,
    /// The user, and the password if there is one.
    pub user: Option<(String, Option<String>)>,
    /// Without the brackets of an IPv6 address.
    pub host: String,
    /// The host and the port, as they are in the URL.
    pub authority: String,
    pub port: Option<u16>,
    /// The path with the query.
    pub path: String,
}

impl Url {
    pub fn parse(raw: &str) -> Result<Url> {
        let fail = |why: &str| Err(err!("parse {}: {why}", quote(redact(raw))));
        if raw.contains(|c: char| c.is_ascii_control()) {
            return fail("invalid control character in URL");
        }
        let without_fragment = raw.split('#').next().unwrap_or_default();
        let Some((scheme, rest)) = without_fragment.split_once("://") else {
            return Ok(Url {
                path: without_fragment.into(),
                ..Url::default()
            });
        };
        let scheme_chars = |c: char| c.is_ascii_alphanumeric() || "+-.".contains(c);
        if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            || !scheme.chars().all(scheme_chars)
        {
            return fail("invalid scheme");
        }
        let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let (user, authority) = match authority.rsplit_once('@') {
            Some((user, authority)) => (Some(user), authority),
            None => (None, authority),
        };
        let user = match user.map(|user| {
            user.split_once(':')
                .map_or((user, None), |(u, p)| (u, Some(p)))
        }) {
            Some((user, password)) => match (unescape(user), password.map(unescape).transpose()) {
                (Ok(user), Ok(password)) => Some((user, password)),
                _ => return fail("invalid URL escape in the user"),
            },
            None => None,
        };
        let (host, port) = match authority.rfind(':') {
            Some(i) if !authority.ends_with(']') => (&authority[..i], &authority[i + 1..]),
            _ => (authority, ""),
        };
        let port = match port {
            "" => None,
            digits => match digits.parse() {
                Ok(port) if digits.bytes().all(|b| b.is_ascii_digit()) => Some(port),
                _ => return fail("invalid port after host"),
            },
        };
        let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
        if bare.unwrap_or(host).contains(['[', ']', ' ', '%'])
            || bare.is_none() && host.contains(':')
        {
            return fail("invalid host");
        }
        if unescape(path.split('?').next().unwrap_or_default()).is_err() {
            return fail("invalid URL escape");
        }
        Ok(Url {
            scheme: scheme.to_lowercase(),
            user,
            host: bare.unwrap_or(host).into(),
            authority: authority.trim_end_matches(':').into(),
            port,
            path: path.into(),
        })
    }

    /// The URL for a request, without the user.
    fn request(&self) -> String {
        let mut url = format!("{}://{}", self.scheme, self.authority);
        if !self.path.starts_with('/') {
            url.push('/');
        }
        for b in self.path.bytes() {
            if b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b) {
                url.push(b.into());
            } else {
                url.push_str(&format!("%{b:02X}"));
            }
        }
        url
    }

    /// Resolves the target of a redirect.
    fn join(&self, target: &str) -> Result<Url> {
        let mut url = Url::parse(target)?;
        if !url.scheme.is_empty() {
            return Ok(url);
        }
        if target.starts_with("//") {
            return Url::parse(&format!("{}:{target}", self.scheme));
        }
        let path = std::mem::take(&mut url.path);
        let old = self.path.split('?').next().unwrap_or_default();
        let path = if path.starts_with('/') {
            path
        } else if path.starts_with('?') {
            format!("{old}{path}")
        } else {
            format!("{}/{path}", old.rsplit_once('/').map_or("", |(dir, _)| dir))
        };
        Ok(Url {
            path,
            ..self.clone()
        })
    }
}

fn unescape(text: &str) -> Result<String> {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b != b'%' {
            out.push(b);
            continue;
        }
        let digit = |i: usize| tail.get(i).and_then(|&b| (b as char).to_digit(16));
        let (Some(high), Some(low)) = (digit(0), digit(1)) else {
            bail!("invalid URL escape in {}", quote(text));
        };
        out.push((high * 16 + low) as u8);
        rest = &tail[2..];
    }
    String::from_utf8(out).map_err(|_| err!("{} is not valid UTF-8", quote(text)))
}

/// Removes the password from a URL.
pub fn redact(raw: &str) -> String {
    let Some(start) = raw.find("://").map(|i| i + 3) else {
        return raw.into();
    };
    let end = raw[start..]
        .find(['/', '?', '#'])
        .map_or(raw.len(), |i| start + i);
    match raw[start..end].rfind('@') {
        Some(at) => match raw[start..start + at].find(':') {
            Some(colon) => format!("{}:xxxxx{}", &raw[..start + colon], &raw[start + at..]),
            None => raw.into(),
        },
        None => raw.into(),
    }
}

/// Returns the URL of a file in the pool. Names can have a literal %.
pub fn file_url(base: &str, name: &str) -> String {
    let mut url = format!("{base}/");
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~$&+=:@".contains(&b) {
            url.push(b.into());
        } else {
            url.push_str(&format!("%{b:02X}"));
        }
    }
    url
}

/// An entry of a .netrc file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Login {
    pub user: String,
    pub password: String,
}

/// More than any index file has. It limits files without a known size.
pub const MAX_FILE_SIZE: u64 = 2 << 30;

pub struct Fetcher {
    /// The time to wait before the second attempt. It doubles after that.
    pub backoff: Duration,
    pub netrc: HashMap<String, Login>,
    pub proxies: Proxies,
    /// No download goes on after this.
    pub deadline: Option<Instant>,
    /// The agents for each route, because an agent has the same proxy for all requests.
    pub(super) agents: std::sync::Mutex<HashMap<Route, Agent>>,
}

/// A failed attempt.
struct Failure {
    error: Error,
    /// Whether another attempt can help.
    retry: bool,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Failure {
            error,
            retry: false,
        }
    }
}

impl Default for Fetcher {
    fn default() -> Self {
        Fetcher {
            backoff: Duration::from_secs(1),
            netrc: HashMap::new(),
            proxies: Proxies::default(),
            deadline: None,
            agents: Default::default(),
        }
    }
}

impl Fetcher {
    /// Returns a fetcher that uses the proxy and netrc of the environment.
    pub fn from_env() -> Result<Fetcher> {
        Ok(Fetcher {
            netrc: load_netrc(std::env::var_os("NETRC").map(PathBuf::from))?,
            proxies: Proxies::from_env(),
            ..Fetcher::default()
        })
    }

    pub fn check_deadline(&self) -> Result<()> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            bail!("context deadline exceeded");
        }
        Ok(())
    }

    /// Downloads a file. If the size is known, a file with more bytes is an error.
    pub fn get(&self, raw: &str, size: Option<u64>) -> Result<Vec<u8>> {
        let limit = size.unwrap_or(MAX_FILE_SIZE);
        self.check_deadline()?;
        if let Some(path) = raw.strip_prefix("file://") {
            return read_local(path, limit);
        }
        const ATTEMPTS: u32 = 4;
        let mut attempt = 0;
        loop {
            let failure = match self.attempt(raw, limit) {
                Ok(data) => return Ok(data),
                Err(failure) => failure,
            };
            self.check_deadline()?;
            attempt += 1;
            if !failure.retry || attempt == ATTEMPTS {
                return Err(failure.error);
            }
            let mut wait = self.backoff * (1 << (attempt - 1));
            if let Some(deadline) = self.deadline {
                wait = wait.min(deadline.saturating_duration_since(Instant::now()));
            }
            std::thread::sleep(wait);
            self.check_deadline()?;
        }
    }

    fn attempt(&self, raw: &str, limit: u64) -> Result<Vec<u8>, Failure> {
        let mut response = self.request(raw)?;
        let status = response.status();
        match status.as_u16() {
            200 => {}
            404 | 410 => return Err(Error::not_found(format!("{}: not found", redact(raw))).into()),
            code => {
                return Err(Failure {
                    error: err!(
                        "{}: {}",
                        redact(raw),
                        status.to_string().replace(" <unknown status code>", "")
                    ),
                    retry: code >= 500 || code == 429 || code == 408,
                });
            }
        }
        let mut data = Vec::new();
        let read = response
            .body_mut()
            .as_reader()
            .take(limit + 1)
            .read_to_end(&mut data);
        read.context(redact(raw))
            .map_err(|error| Failure { error, retry: true })?;
        if data.len() as u64 > limit {
            return Err(err!("{} is larger than {limit} bytes", redact(raw)).into());
        }
        Ok(data)
    }

    /// Sends a request, and follows redirects. Each has a route and a login of its own.
    fn request(&self, raw: &str) -> Result<Response<Body>, Failure> {
        let mut url = Url::parse(raw)?;
        if url.user.is_none() {
            let login = self.netrc.get(&url.host).cloned();
            url.user = login.map(|login| (login.user, Some(login.password)));
        }
        for _ in 0..10 {
            if !["http", "https"].contains(&url.scheme.as_str()) || url.host.is_empty() {
                return Err(err!("{}: unsupported URL", redact(raw)).into());
            }
            let route = self.proxies.route(&url)?;
            let mut request = self
                .agent(route)?
                .get(url.request())
                .header(USER_AGENT, "rules_distroless");
            if let Some((user, password)) = &url.user {
                let login = format!("{user}:{}", password.as_deref().unwrap_or_default());
                let login = base64::prelude::BASE64_STANDARD.encode(login);
                request = request.header(AUTHORIZATION, format!("Basic {login}"));
            }
            let left = self
                .deadline
                .map(|deadline| deadline.saturating_duration_since(Instant::now()));
            let request = request.config().timeout_global(left).build();
            let response = request.call().map_err(|e| failure(&e, raw))?;
            let target = match response.status().as_u16() {
                301 | 302 | 303 | 307 | 308 => response.headers().get(LOCATION),
                _ => None,
            };
            let Some(target) = target else {
                return Ok(response);
            };
            let target = String::from_utf8_lossy(target.as_bytes());
            let mut next = url.join(&target).context(redact(raw))?;
            // The login is only for its own server.
            if next.user.is_none() && next.scheme == url.scheme && next.authority == url.authority {
                next.user = url.user.take();
            }
            url = next;
        }
        Err(err!("{}: stopped after 10 redirects", redact(raw)).into())
    }

    fn agent(&self, route: Route) -> Result<Agent> {
        let mut agents = self.agents.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(agent) = agents.get(&route) {
            return Ok(agent.clone());
        }
        let mut config = Agent::config_builder()
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .max_idle_connections_per_host(8)
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(60)));
        if route.is_https() {
            config = config.tls_config(TlsConfig::builder().root_certs(roots()).build());
        }
        let agent = proxy::agent(config, &route)?;
        agents.insert(route, agent.clone());
        Ok(agent)
    }
}

/// Returns the certificates of the system, or those of Mozilla if there are none.
fn roots() -> RootCerts {
    static ROOTS: OnceLock<RootCerts> = OnceLock::new();
    let load = || {
        let certs = rustls_native_certs::load_native_certs().certs;
        if certs.is_empty() {
            return RootCerts::WebPki;
        }
        let certs: Vec<_> = certs
            .iter()
            .map(|der| Certificate::from_der(der).to_owned())
            .collect();
        RootCerts::new_with_certs(&certs)
    };
    ROOTS.get_or_init(load).clone()
}

fn failure(e: &ureq::Error, raw: &str) -> Failure {
    let msg = match e {
        ureq::Error::Io(e) => Error::from(std::io::Error::new(e.kind(), e.to_string())).to_string(),
        _ => e.to_string(),
    };
    let unknown_host = matches!(e, ureq::Error::HostNotFound)
        || [
            "Name or service not known",
            "nodename nor servname",
            "No such host is known",
            "Name does not resolve",
        ]
        .iter()
        .any(|part| msg.contains(part));
    let permanent = unknown_host || matches!(e, ureq::Error::BadUri(_) | ureq::Error::Http(_));
    Failure {
        error: err!("{}: {msg}", redact(raw)),
        retry: !permanent,
    }
}

fn read_local(path: &str, limit: u64) -> Result<Vec<u8>> {
    let path = unescape(path)?;
    let path = if cfg!(windows) {
        path.trim_start_matches('/')
    } else {
        &path
    };
    let info = match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::not_found(format!("{path}: not found")));
        }
        info => info.context(path)?,
    };
    if info.len() > limit {
        bail!("{path} is larger than {limit} bytes");
    }
    read_file(path)
}

fn load_netrc(name: Option<PathBuf>) -> Result<HashMap<String, Login>> {
    let name = name.filter(|name| !name.as_os_str().is_empty());
    // There is no home directory in some sandboxes.
    let Some(name) = name.or_else(|| std::env::home_dir().map(|home| home.join(".netrc"))) else {
        return Ok(HashMap::new());
    };
    match read_file(name) {
        Ok(data) => Ok(parse_netrc(&String::from_utf8_lossy(&data))),
        Err(e) if e.not_found => Ok(HashMap::new()),
        Err(e) => Err(e),
    }
}

fn parse_netrc(text: &str) -> HashMap<String, Login> {
    let mut result: HashMap<String, Login> = HashMap::new();
    let mut machine = "";
    let mut in_macro = false;
    for line in text.lines() {
        if in_macro {
            in_macro = !line.trim().is_empty(); // A macro ends with an empty line.
            continue;
        }
        let mut words = line.split_whitespace();
        while let Some(word) = words.next() {
            if word.starts_with('#') {
                break;
            }
            if word == "macdef" {
                in_macro = true;
                break;
            }
            if word == "default" {
                machine = ""; // Never send it to a repository that it is not for.
                continue;
            }
            let Some(value) = words.next() else { break };
            if word == "machine" {
                machine = value;
            } else if !machine.is_empty() && word == "login" {
                result.entry(machine.into()).or_default().user = value.into();
            } else if !machine.is_empty() && word == "password" {
                result.entry(machine.into()).or_default().password = value.into();
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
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
            ("https://a:b@c/d:e@f", "https://a:xxxxx@c/d:e@f"),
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
        let slow = Fetcher {
            backoff: Duration::from_secs(60),
            deadline: Some(Instant::now() + Duration::from_millis(300)),
            ..fetcher()
        };
        want_error(slow.get(&server.url, None), "deadline exceeded");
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
}
