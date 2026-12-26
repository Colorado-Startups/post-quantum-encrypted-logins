//! Strict HTTPS origin allowlist for `pq_auth_fetch_authenticated`.

use std::collections::BTreeSet;

use url::Url;

use crate::bridge::IpcError;

fn has_ws_or_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f) || s.chars().any(char::is_whitespace)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "[::1]" | "localhost")
}

/// Canonical allowlist of origins permitted for authenticated proxy requests.
///
/// An empty allowlist denies every proxy request by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginAllowlist {
    allowed_origins: BTreeSet<String>,
    allow_http_loopback: bool,
}

impl OriginAllowlist {
    /// Builds a strict HTTPS-only origin allowlist.
    ///
    /// Rejects non-HTTPS schemes, userinfo, non-root paths, query strings,
    /// fragments, wildcards, whitespace, and control characters.
    pub fn new<I, S>(origins: I) -> Result<Self, IpcError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::build(origins, false)
    }

    /// Builds an origin allowlist that also permits `http://` strictly for
    /// loopback hosts (`127.0.0.1`, `[::1]`, `localhost`) in local dev or tests.
    pub fn new_allowing_loopback_http<I, S>(origins: I) -> Result<Self, IpcError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::build(origins, true)
    }

    fn build<I, S>(origins: I, allow_http_loopback: bool) -> Result<Self, IpcError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed_origins = BTreeSet::new();
        for raw in origins {
            let entry = raw.as_ref();
            if entry.is_empty()
                || has_ws_or_control(entry)
                || entry.contains('*')
                || entry.contains('?')
                || entry.contains('#')
            {
                return Err(IpcError::new("invalid_origin", "origin entry is malformed"));
            }
            let parsed = Url::parse(entry)
                .map_err(|_| IpcError::new("invalid_origin", "origin entry is malformed"))?;
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(IpcError::new(
                    "invalid_origin",
                    "origin entry must not contain credentials",
                ));
            }
            if parsed.path() != "/" && !parsed.path().is_empty() {
                return Err(IpcError::new(
                    "invalid_origin",
                    "origin entry must not include a path",
                ));
            }
            let Some(host) = parsed.host_str() else {
                return Err(IpcError::new("invalid_origin", "origin entry missing host"));
            };
            let scheme_allowed = match parsed.scheme() {
                "https" => !host.is_empty(),
                "http" => allow_http_loopback && is_loopback_host(host),
                _ => false,
            };
            if !scheme_allowed {
                return Err(IpcError::new("invalid_origin", "origin entry must use HTTPS"));
            }
            allowed_origins.insert(parsed.origin().ascii_serialization());
        }
        Ok(Self { allowed_origins, allow_http_loopback })
    }

    /// Returns `true` when no origins are allowlisted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allowed_origins.is_empty()
    }

    /// Returns the number of normalized origins in the allowlist.
    #[must_use]
    pub fn len(&self) -> usize {
        self.allowed_origins.len()
    }

    /// Validates a target URL and confirms its canonical origin is allowlisted.
    pub fn validate_url(&self, raw_url: &str) -> Result<Url, IpcError> {
        if raw_url.is_empty() || has_ws_or_control(raw_url) || raw_url.contains('#') {
            return Err(IpcError::new("invalid_url", "request URL is invalid"));
        }
        let parsed = Url::parse(raw_url)
            .map_err(|_| IpcError::new("invalid_url", "request URL is malformed"))?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(IpcError::new(
                "invalid_url",
                "request URL must not contain credentials or fragments",
            ));
        }
        let Some(host) = parsed.host_str() else {
            return Err(IpcError::new("invalid_url", "request URL missing host"));
        };
        let scheme_allowed = match parsed.scheme() {
            "https" => !host.is_empty(),
            "http" => self.allow_http_loopback && is_loopback_host(host),
            _ => false,
        };
        if !scheme_allowed {
            return Err(IpcError::new("origin_not_allowed", "request URL must use HTTPS"));
        }
        let canonical = parsed.origin().ascii_serialization();
        if !self.allowed_origins.contains(&canonical) {
            return Err(IpcError::new("origin_not_allowed", "request origin is not allowlisted"));
        }
        Ok(parsed)
    }
}
