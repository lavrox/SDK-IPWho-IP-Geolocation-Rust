use std::fmt;

use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use thiserror::Error;

// ═══════════════════════════════════════════════════════════════════════════
// Error types
// ═══════════════════════════════════════════════════════════════════════════

/// Errors that can occur when using the IPWho API.
#[derive(Debug, Error)]
pub enum IpWhoError {
    /// Network / HTTP transport error.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    /// The API returned an unsuccessful HTTP status.
    #[error("API error (status {status}): {message}")]
    Api {
        status: reqwest::StatusCode,
        message: String,
    },

    /// The API responded with `success: false` and an optional message.
    #[error("API returned success=false: {0}")]
    ApiLogical(String),

    /// Failed to parse the JSON response body.
    #[error("JSON deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// URL construction error.
    #[error("URL parse error: {0}")]
    Url(#[from] url::ParseError),

    /// Client-side validation error.
    #[error("{0}")]
    Validation(String),
}

// ═══════════════════════════════════════════════════════════════════════════
// Domain models — exact schema from ipwho-openapi.yaml
// ═══════════════════════════════════════════════════════════════════════════

/// Geographic location data for the queried IP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoLocation {
    #[serde(default, rename = "continent")]
    pub continent: Option<String>,
    #[serde(default, rename = "continentCode")]
    pub continent_code: Option<String>,
    #[serde(default, rename = "country")]
    pub country: Option<String>,
    #[serde(default, rename = "countryCode")]
    pub country_code: Option<String>,
    #[serde(default, rename = "capital")]
    pub capital: Option<String>,
    #[serde(default, rename = "region")]
    pub region: Option<String>,
    #[serde(default, rename = "regionCode")]
    pub region_code: Option<String>,
    #[serde(default, rename = "city")]
    pub city: Option<String>,
    #[serde(default, rename = "postal_Code")]
    pub postal_code: Option<String>,
    #[serde(default, rename = "dial_code")]
    pub dial_code: Option<String>,
    #[serde(default, rename = "is_in_eu")]
    pub is_in_eu: Option<bool>,
    #[serde(default, rename = "latitude")]
    pub latitude: Option<f64>,
    #[serde(default, rename = "longitude")]
    pub longitude: Option<f64>,
    #[serde(default, rename = "accuracy_radius")]
    pub accuracy_radius: Option<f64>,
}

/// Timezone information for the queried IP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Timezone {
    #[serde(default, rename = "time_zone")]
    pub time_zone: Option<String>,
    #[serde(default, rename = "abbr")]
    pub abbr: Option<String>,
    #[serde(default, rename = "offset")]
    pub offset: Option<i64>,
    #[serde(default, rename = "is_dst")]
    pub is_dst: Option<bool>,
    #[serde(default, rename = "utc")]
    pub utc: Option<String>,
    #[serde(default, rename = "current_time")]
    pub current_time: Option<String>,
}

/// Flag information for the IP's country.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flag {
    #[serde(default, rename = "flag_Icon")]
    pub flag_icon: Option<String>,
    #[serde(default, rename = "flag_unicode")]
    pub flag_unicode: Option<String>,
}

/// Currency information for the IP's country.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Currency {
    #[serde(default, rename = "code")]
    pub code: Option<String>,
    #[serde(default, rename = "symbol")]
    pub symbol: Option<String>,
    #[serde(default, rename = "name")]
    pub name: Option<String>,
    #[serde(default, rename = "name_plural")]
    pub name_plural: Option<String>,
    #[serde(default, rename = "hex_unicode")]
    pub hex_unicode: Option<String>,
}

/// Network connection details for the queried IP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    #[serde(default, rename = "asn_number")]
    pub asn_number: Option<i64>,
    #[serde(default, rename = "asn_org")]
    pub asn_org: Option<String>,
    #[serde(default, rename = "isp")]
    pub isp: Option<String>,
    #[serde(default, rename = "org")]
    pub org: Option<String>,
    #[serde(default, rename = "domain")]
    pub domain: Option<String>,
    #[serde(default, rename = "connection_type")]
    pub connection_type: Option<String>,
}

/// Security / threat intelligence for the queried IP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Security {
    #[serde(default, rename = "isVpn")]
    pub is_vpn: Option<bool>,
    #[serde(default, rename = "isTor")]
    pub is_tor: Option<bool>,
    /// One of: "low", "medium", "high"
    #[serde(default, rename = "isThreat")]
    pub is_threat: Option<String>,
}

// User-agent sub-types

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Browser {
    #[serde(default, rename = "name")]
    pub name: Option<String>,
    #[serde(default, rename = "version")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Engine {
    #[serde(default, rename = "name")]
    pub name: Option<String>,
    #[serde(default, rename = "version")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OS {
    #[serde(default, rename = "name")]
    pub name: Option<String>,
    #[serde(default, rename = "version")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    #[serde(default, rename = "type")]
    pub type_field: Option<String>,
    #[serde(default, rename = "vendor")]
    pub vendor: Option<String>,
    #[serde(default, rename = "model")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CPU {
    #[serde(default, rename = "architecture")]
    pub architecture: Option<String>,
}

/// User-agent details parsed from the IP's traffic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAgent {
    #[serde(default, rename = "browser")]
    pub browser: Option<Browser>,
    #[serde(default, rename = "engine")]
    pub engine: Option<Engine>,
    #[serde(default, rename = "os")]
    pub os: Option<OS>,
    #[serde(default, rename = "device")]
    pub device: Option<Device>,
    #[serde(default, rename = "cpu")]
    pub cpu: Option<CPU>,
}

/// The `data` payload inside a successful `IpGeoResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoData {
    #[serde(default, rename = "ip")]
    pub ip: String,
    #[serde(default, rename = "geoLocation")]
    pub geo_location: Option<GeoLocation>,
    #[serde(default, rename = "timezone")]
    pub timezone: Option<Timezone>,
    #[serde(default, rename = "flag")]
    pub flag: Option<Flag>,
    #[serde(default, rename = "currency")]
    pub currency: Option<Currency>,
    #[serde(default, rename = "connection")]
    pub connection: Option<Connection>,
    #[serde(default, rename = "security")]
    pub security: Option<Security>,
    #[serde(default, rename = "userAgent")]
    pub user_agent: Option<UserAgent>,
}

impl GeoData {
    fn from_raw_text(text: String) -> Self {
        Self {
            ip: text,
            geo_location: None,
            timezone: None,
            flag: None,
            currency: None,
            connection: None,
            security: None,
            user_agent: None,
        }
    }
}

/// Top-level API response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpGeoResponse {
    #[serde(default, rename = "success")]
    pub success: bool,
    #[serde(default, rename = "data")]
    pub data: Option<GeoData>,
    /// Present only when `success` is `false`.
    #[serde(default, rename = "message")]
    pub message: Option<String>,
}

/// Error payload returned on non-200 responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    #[serde(default, rename = "success")]
    pub success: bool,
    #[serde(default, rename = "message")]
    pub message: Option<String>,
}

/// Wraps the `responseArray` from the bulk endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkData {
    #[serde(
        default,
        rename = "responseArray",
        deserialize_with = "deserialize_bulk_rows"
    )]
    pub response_array: Option<Vec<IpGeoResponse>>,
}

fn deserialize_bulk_rows<'de, D>(deserializer: D) -> Result<Option<Vec<IpGeoResponse>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let rows: Option<Vec<serde_json::Value>> = Option::deserialize(deserializer)?;
    rows.map(|rows| {
        rows.into_iter()
            .map(bulk_row)
            .collect::<Result<Vec<_>, _>>()
    })
    .transpose()
    .map_err(serde::de::Error::custom)
}

/// Reads one bulk result. The API sends each row flat:
/// `{success, ip, geoLocation, ...}` or `{success: false, ip, message}`.
/// A row already nested under `data` is accepted too.
fn bulk_row(row: serde_json::Value) -> Result<IpGeoResponse, serde_json::Error> {
    let mut response = IpGeoResponse::deserialize(&row)?;
    if row.get("data").is_none() {
        response.data = Some(GeoData::deserialize(&row)?);
    }
    if !response.success {
        response.message = error_message(&row).map(str::to_owned);
    }
    Ok(response)
}

/// Response from the `/bulk/{bulkIP}` endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkResponse {
    #[serde(default, rename = "success")]
    pub success: bool,
    #[serde(default = "default_data")]
    pub data: Option<BulkData>,
}

fn default_data() -> Option<BulkData> {
    None
}

// ═══════════════════════════════════════════════════════════════════════════
// Client
// ═══════════════════════════════════════════════════════════════════════════

/// Rust client for the IPWho IP Geolocation API.
#[derive(Clone)]
pub struct IPWhoClient {
    http: reqwest::Client,
    base_url: Url,
    api_key: String,
}

impl fmt::Debug for IPWhoClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IPWhoClient")
            .finish_non_exhaustive()
    }
}

impl IPWhoClient {
    /// Create a new client with the given API key.
    ///
    /// The key is trimmed and sent as `Authorization: Bearer`.
    /// An empty key or a key containing non-printable or non-ASCII characters is rejected.
    pub fn new<S: Into<String>>(api_key: S) -> Result<Self, IpWhoError> {
        let api_key = api_key.into().trim().to_owned();
        authorization(&api_key)?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("ipwho-rust-sdk/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let base_url = Url::parse("https://api.ipwho.org")?;
        Ok(Self {
            http,
            base_url,
            api_key,
        })
    }

    /// Create a new client with a custom HTTP client and base URL.
    ///
    /// Lookup paths are appended to the base path, and its query is preserved.
    /// Requests validate the trimmed API key before sending it as a Bearer header.
    pub fn with_client<S: Into<String>>(api_key: S, http: reqwest::Client, base_url: Url) -> Self {
        Self {
            http,
            base_url,
            api_key: api_key.into().trim().to_owned(),
        }
    }

    // ── Public API ─────────────────────────────────────────────────────

    /// Look up geolocation data for a specific IP address.
    ///
    /// - `ip`: IPv4 or IPv6 address.
    /// - `format`: Response format (`"json"`, `"xml"`, `"csv"`). Default is `"json"`.
    /// - `fields`: Optional comma-separated field filter (e.g. `"geoLocation,timezone"`).
    pub async fn lookup(
        &self,
        ip: &str,
        format: Option<&str>,
        fields: Option<&str>,
    ) -> Result<IpGeoResponse, IpWhoError> {
        let url = self.endpoint(&["ip", ip])?;
        self.request(url, format, fields).await
    }

    /// Look up geolocation data for the caller's own IP address.
    ///
    /// - `format`: Response format.
    /// - `fields`: Optional comma-separated field filter.
    pub async fn me(
        &self,
        format: Option<&str>,
        fields: Option<&str>,
    ) -> Result<IpGeoResponse, IpWhoError> {
        self.request(self.endpoint(&["me"])?, format, fields).await
    }

    /// Perform a bulk IP lookup.
    ///
    /// - `ips`: Slice of IPv4/IPv6 addresses.
    ///
    /// Rows retain the server's order. Check each row's `success`.
    /// A failed row can carry the address and a message or API error code.
    pub async fn bulk(&self, ips: &[&str]) -> Result<BulkResponse, IpWhoError> {
        if ips.is_empty() {
            return Err(IpWhoError::Validation("IP list must not be empty".into()));
        }
        let url = self.endpoint(&["bulk", &ips.join(",")])?;
        let resp = self.send(url).await?;
        let status = resp.status();
        let text = resp.text().await.map_err(reqwest::Error::without_url)?;

        if !status.is_success() {
            return Err(self.parse_error(status, &text));
        }

        let mut parsed: BulkResponse = self.read_json(&text)?;
        if !parsed.success {
            return Err(self.logical_error(&text, "Bulk API returned success=false"));
        }
        if let Some(rows) = parsed
            .data
            .as_mut()
            .and_then(|data| data.response_array.as_mut())
        {
            for row in rows.iter_mut().filter(|row| !row.success) {
                if let Some(message) = &mut row.message {
                    *message = self.redact(message);
                }
            }
        }
        Ok(parsed)
    }

    // ── Internal ───────────────────────────────────────────────────────

    fn endpoint(&self, segments: &[&str]) -> Result<Url, IpWhoError> {
        let mut url = self.base_url.clone();
        url.path_segments_mut()
            .map_err(|()| url::ParseError::RelativeUrlWithCannotBeABaseBase)?
            .pop_if_empty()
            .extend(segments);
        url.set_fragment(None);
        Ok(url)
    }

    async fn request(
        &self,
        mut url: Url,
        format: Option<&str>,
        fields: Option<&str>,
    ) -> Result<IpGeoResponse, IpWhoError> {
        let format = format.filter(|f| !f.is_empty() && !f.eq_ignore_ascii_case("json"));
        let raw_requested =
            format.is_some_and(|f| f.eq_ignore_ascii_case("csv") || f.eq_ignore_ascii_case("xml"));
        let fields = fields.filter(|f| !f.is_empty());
        // Only open the query when there is something to add, to avoid a bare "?".
        if format.is_some() || fields.is_some() {
            let mut qp = url.query_pairs_mut();
            if let Some(f) = format {
                qp.append_pair("format", f);
            }
            if let Some(f) = fields {
                qp.append_pair("get", f);
            }
        }

        let resp = self.send(url).await?;
        let status = resp.status();
        let json_content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|header| header.to_str().ok())
            .and_then(|header| header.split(';').next())
            .is_some_and(|media_type| {
                let media_type = media_type.trim().to_ascii_lowercase();
                media_type == "application/json" || media_type.ends_with("+json")
            });
        let text = resp.text().await.map_err(reqwest::Error::without_url)?;

        if !status.is_success() {
            return Err(self.parse_error(status, &text));
        }

        // A gateway can return a JSON envelope even when CSV or XML was requested.
        if raw_requested && !json_content_type && !json_body(&text).trim_start().starts_with('{') {
            return Ok(IpGeoResponse {
                success: true,
                data: Some(GeoData::from_raw_text(text)),
                message: None,
            });
        }

        let parsed: IpGeoResponse = self.read_json(&text)?;
        if !parsed.success {
            return Err(self.logical_error(&text, "API returned success=false"));
        }
        Ok(parsed)
    }

    async fn send(&self, url: Url) -> Result<reqwest::Response, IpWhoError> {
        let response = self
            .http
            .get(url)
            .header(AUTHORIZATION, authorization(&self.api_key)?)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        Ok(response)
    }

    fn read_json<T: serde::de::DeserializeOwned>(&self, body: &str) -> Result<T, IpWhoError> {
        serde_json::from_str(json_body(body)).map_err(|error: serde_json::Error| {
            if !self.api_key.is_empty() && error.to_string().contains(&self.api_key) {
                IpWhoError::Json(serde::de::Error::custom(self.redact(&error.to_string())))
            } else {
                IpWhoError::Json(error)
            }
        })
    }

    fn redact(&self, message: &str) -> String {
        if self.api_key.is_empty() {
            message.to_owned()
        } else {
            message.replace(&self.api_key, "[REDACTED]")
        }
    }

    fn logical_error(&self, body: &str, fallback: &str) -> IpWhoError {
        let value = serde_json::from_str(json_body(body)).unwrap_or(serde_json::Value::Null);
        IpWhoError::ApiLogical(self.redact(error_message(&value).unwrap_or(fallback)))
    }

    fn parse_error(&self, status: reqwest::StatusCode, body: &str) -> IpWhoError {
        let message = match serde_json::from_str(json_body(body)) {
            Ok(value) => self.redact(error_message(&value).unwrap_or("unknown error")),
            Err(_) => self.redact(body),
        };
        IpWhoError::Api { status, message }
    }
}

fn authorization(key: &str) -> Result<HeaderValue, IpWhoError> {
    if key.is_empty() {
        return Err(IpWhoError::Validation("api_key is required".into()));
    }
    let mut header = HeaderValue::from_str(&format!("Bearer {key}"))
        .ok()
        .filter(|_| key.bytes().all(|byte| (b' '..=b'~').contains(&byte)))
        .ok_or_else(|| {
            IpWhoError::Validation("api_key contains characters that are not allowed".into())
        })?;
    header.set_sensitive(true);
    Ok(header)
}

fn json_body(body: &str) -> &str {
    body.strip_prefix('\u{feff}').unwrap_or(body)
}

fn error_message(value: &serde_json::Value) -> Option<&str> {
    ["message", "error"].into_iter().find_map(|key| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|message| !message.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_single_ip_response() {
        let json = r#"{
            "success": true,
            "data": {
                "ip": "8.8.8.8",
                "geoLocation": {
                    "continent": "North America",
                    "continentCode": "NA",
                    "country": "United States",
                    "countryCode": "US",
                    "capital": "Washington",
                    "region": "California",
                    "regionCode": "CA",
                    "city": "Mountain View",
                    "postal_Code": "94043",
                    "dial_code": "1",
                    "is_in_eu": false,
                    "latitude": 37.4056,
                    "longitude": -122.0775,
                    "accuracy_radius": 10.0
                }
            }
        }"#;
        let resp: IpGeoResponse = serde_json::from_str(json).unwrap();
        assert!(resp.success);
        let data = resp.data.unwrap();
        assert_eq!(data.ip, "8.8.8.8");
        let gl = data.geo_location.unwrap();
        assert_eq!(gl.country.as_deref(), Some("United States"));
        assert_eq!(gl.city.as_deref(), Some("Mountain View"));
    }

    #[test]
    fn deserialize_bulk_response() {
        let json = r#"{
            "success": true,
            "data": {
                "responseArray": [
                    {
                        "success": true,
                        "data": {
                            "ip": "8.8.8.8"
                        }
                    },
                    {
                        "success": true,
                        "data": {
                            "ip": "1.1.1.1"
                        }
                    }
                ]
            }
        }"#;
        let resp: BulkResponse = serde_json::from_str(json).unwrap();
        assert!(resp.success);
        let items = resp.data.unwrap().response_array.unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].data.as_ref().unwrap().ip, "8.8.8.8");
        assert_eq!(items[1].data.as_ref().unwrap().ip, "1.1.1.1");
    }

    #[test]
    fn deserialize_error() {
        let json = r#"{"success": false, "message": "Invalid API key"}"#;
        let err: ErrorResponse = serde_json::from_str(json).unwrap();
        assert!(!err.success);
        assert_eq!(err.message.as_deref(), Some("Invalid API key"));
    }
}
