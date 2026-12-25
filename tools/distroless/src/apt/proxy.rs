//! Chooses the proxy for a request.

use std::fmt;
use std::net::IpAddr;

use base64::Engine;
use ureq::config::{Config, ConfigBuilder};
use ureq::http::Uri;
use ureq::typestate::AgentScope;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, NextTimeout, TcpConnector, Transport,
};
use ureq::{Agent, Proxy};

use super::fetch::Url;
use crate::util::Result;
use crate::{bail, err};

/// The proxies of the environment.
#[derive(Clone, Debug, Default)]
pub struct Proxies {
    pub http: String,
    pub https: String,
    /// The hosts that need no proxy, separated by commas.
    pub none: String,
}

/// How to connect to a server.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    Direct {
        https: bool,
    },
    /// A tunnel through the proxy.
    Tunnel {
        https: bool,
        proxy: String,
    },
    /// Sends requests to the proxy, with the whole URL.
    Forward {
        proxy: String,
    },
}

impl Route {
    pub fn is_https(&self) -> bool {
        match self {
            Route::Direct { https } => *https,
            // The proxy itself can use TLS.
            Route::Tunnel { https, proxy } => *https || proxy.starts_with("https:"),
            Route::Forward { .. } => false,
        }
    }
}

impl Proxies {
    pub fn from_env() -> Proxies {
        let var = |name: &str| {
            let value = std::env::var(name).ok().filter(|value| !value.is_empty());
            value
                .or_else(|| std::env::var(name.to_lowercase()).ok())
                .unwrap_or_default()
        };
        Proxies {
            http: var("HTTP_PROXY"),
            https: var("HTTPS_PROXY"),
            none: var("NO_PROXY"),
        }
    }

    pub fn route(&self, url: &Url) -> Result<Route> {
        let https = url.scheme == "https";
        let proxy = if https { &self.https } else { &self.http };
        if proxy.is_empty() || self.is_excluded(url) {
            return Ok(Route::Direct { https });
        }
        let proxy = if proxy.contains("://") {
            // The proxy resolves the names of hosts.
            proxy.replacen("socks5://", "socks5h://", 1)
        } else {
            format!("http://{proxy}")
        };
        if Url::parse(&proxy)?.host.is_empty() {
            bail!("invalid proxy address {}", super::fetch::redact(&proxy));
        }
        // Many proxies only allow tunnels for HTTPS.
        if !https && proxy.starts_with("http://") {
            return Ok(Route::Forward { proxy });
        }
        Ok(Route::Tunnel { https, proxy })
    }

    fn is_excluded(&self, url: &Url) -> bool {
        let host = url.host.trim_end_matches('.').to_lowercase();
        let ip: Option<IpAddr> = host.parse().ok();
        if host == "localhost" || ip.is_some_and(|ip| ip.is_loopback()) {
            return true;
        }
        let port = url
            .port
            .unwrap_or(if url.scheme == "https" { 443 } else { 80 });
        self.none.split(',').any(|entry| {
            let entry = entry.trim().to_lowercase();
            if entry == "*" {
                return true;
            }
            if let (Some(ip), Some((network, bits))) = (ip, entry.split_once('/')) {
                return in_network(ip, network, bits);
            }
            let (name, wanted) = match entry.rsplit_once(':') {
                Some((name, digits)) if entry.parse::<IpAddr>().is_err() => {
                    match digits.parse::<u16>() {
                        Ok(wanted) => (name, Some(wanted)),
                        Err(_) => return false,
                    }
                }
                _ => (entry.as_str(), None),
            };
            if name.is_empty() || wanted.is_some_and(|wanted| wanted != port) {
                return false;
            }
            let name = name.trim_start_matches('[').trim_end_matches(']');
            if let Some(ip) = ip {
                return name.parse() == Ok(ip);
            }
            // `.example.com` has only the subdomains, `example.com` has itself too.
            let name = name.strip_prefix('*').unwrap_or(name);
            match host.strip_suffix(name) {
                Some(rest) => {
                    name.starts_with('.') && !rest.is_empty()
                        || rest.is_empty()
                        || rest.ends_with('.')
                }
                None => false,
            }
        })
    }
}

fn in_network(ip: IpAddr, network: &str, bits: &str) -> bool {
    let (Ok(network), Ok(bits)) = (network.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(network)) if bits <= 32 => {
            (ip.to_bits() ^ network.to_bits()).leading_zeros() >= bits
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) if bits <= 128 => {
            (ip.to_bits() ^ network.to_bits()).leading_zeros() >= bits
        }
        _ => false,
    }
}

/// Makes an agent for a route.
pub fn agent(config: ConfigBuilder<AgentScope>, route: &Route) -> Result<Agent> {
    let invalid = |proxy: &str| err!("invalid proxy address {}", super::fetch::redact(proxy));
    match route {
        Route::Direct { .. } => Ok(config.build().into()),
        Route::Tunnel { proxy, .. } => {
            let proxy = Proxy::new(proxy).map_err(|_| invalid(proxy))?;
            Ok(config.proxy(Some(proxy)).build().into())
        }
        Route::Forward { proxy } => {
            let url = Url::parse(proxy)?;
            let address = format!("http://{}/", url.authority)
                .parse()
                .map_err(|_| invalid(proxy))?;
            let login = url.user.map(|(user, password)| {
                let login = format!("{user}:{}", password.unwrap_or_default());
                base64::prelude::BASE64_STANDARD.encode(login)
            });
            let connector = TcpConnector::default().chain(ForwardConnector { login });
            Ok(Agent::with_parts(
                config.build(),
                connector,
                ProxyResolver(address),
            ))
        }
    }
}

/// Resolves every host to the address of the proxy.
#[derive(Debug)]
struct ProxyResolver(Uri);

impl Resolver for ProxyResolver {
    fn resolve(
        &self,
        _: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        DefaultResolver::default().resolve(&self.0, config, timeout)
    }
}

struct ForwardConnector {
    login: Option<String>,
}

impl fmt::Debug for ForwardConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ForwardConnector")
    }
}

impl<In: Transport> Connector<In> for ForwardConnector {
    type Out = Forward<In>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(inner) = chained else {
            return Ok(None);
        };
        let host = details
            .uri
            .authority()
            .map_or("", |authority| authority.as_str());
        let login = self
            .login
            .as_ref()
            .map(|login| format!("Proxy-Authorization: Basic {login}\r\n"));
        Ok(Some(Forward {
            inner,
            origin: format!("http://{host}"),
            login: login.unwrap_or_default(),
        }))
    }
}

/// Puts the origin in front of the path in every request, and adds the login.
struct Forward<T> {
    inner: T,
    origin: String,
    login: String,
}

impl<T> fmt::Debug for Forward<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Forward")
    }
}

impl<T: Transport> Transport for Forward<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        // Requests have no body, so this is the start of the header.
        let output = self.inner.buffers().output();
        let Some(rest) = output[..amount].strip_prefix(b"GET ") else {
            return self.inner.transmit_output(amount, timeout);
        };
        let line = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .map_or(rest.len(), |i| i + 2);
        let mut header = Vec::from(b"GET ");
        header.extend(self.origin.as_bytes());
        header.extend(&rest[..line]);
        header.extend(self.login.as_bytes());
        header.extend(&rest[line..]);
        let Some(space) = output.get_mut(..header.len()) else {
            return Err(std::io::Error::other("the request is too long").into());
        };
        space.copy_from_slice(&header);
        self.inner.transmit_output(header.len(), timeout)
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.inner.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apt::fetch::Fetcher;
    use crate::apt::tests::{Reply, Server};

    #[test]
    fn routes() {
        let proxies = Proxies {
            http: "proxy:3128".into(),
            https: "socks5://proxy".into(),
            none: "example.com, .example.org,10.0.0.0/8,192.0.2.1,example.net:8080,*.example.edu,fd00::/8".into(),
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
            let got = String::from_utf8(fetcher.get("http://repo.invalid:81/a?b", None).unwrap())
                .unwrap();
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
}
