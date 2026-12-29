# IPWho ([ipwho.org](https://www.ipwho.org)) Rust SDK

[![crates.io](https://img.shields.io/crates/v/ipwho-sdk?style=flat-square)](https://crates.io/crates/ipwho-sdk) [![docs.rs](https://img.shields.io/docsrs/ipwho-sdk?style=flat-square)](https://docs.rs/ipwho-sdk) [![license](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/lavrox/SDK-IPWho-IP-Geolocation-Rust/blob/main/LICENSE)

Official Rust SDK for the [IPWho](https://www.ipwho.org) **IP geolocation API** — geoip lookup, IP location, IP to country / latitude / longitude, ASN/ISP, timezone, currency, flag, and basic VPN, Tor and threat-level signals. Works as an IP lookup / ip-geolocation client for IPv4 and IPv6 (`lookup`, `me`, `bulk`).

- Product: [ipwho.org](https://www.ipwho.org)
- API docs: [ipwho.org/docs](https://www.ipwho.org/docs)
- Get an API key: [ipwho.org/free-plan](https://www.ipwho.org/free-plan) (free [Lavrox](https://lavrox.com) account)
- Live API host: `https://api.ipwho.org`

## API key

Open a free [Lavrox](https://lavrox.com) account to get an API key for [IPWho](https://www.ipwho.org). Create your key at [ipwho.org/free-plan](https://www.ipwho.org/free-plan) — no credit card required.

## Installation

After 2.0.0 is published, install the SDK and the Tokio runtime used by the example.

```bash
cargo add ipwho-sdk@2.0.0
cargo add tokio@1 --features macros,rt-multi-thread
```

## Quick Start

```rust
use ipwho_sdk::IPWhoClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = IPWhoClient::new(std::env::var("IPWHO_API_KEY")?)?;

    let resp = client.lookup("8.8.8.8", None, None).await?;
    let me = client.me(None, None).await?;
    let bulk = client.bulk(&["8.8.8.8", "1.1.1.1"]).await?;
    println!("{resp:?} {me:?} {bulk:?}");
    Ok(())
}
```

```
IpGeoResponse
├── success
├── message
└── data: Option<GeoData>
    ├── ip
    ├── geo_location
    ├── timezone
    ├── flag
    ├── currency
    ├── connection
    ├── security
    └── user_agent
```

The client sends your API key in the `Authorization: Bearer` header.

## Reading the full response (8.8.8.8)

Live [IPWho](https://www.ipwho.org) values: United States, ASN 15169, America/Chicago, dial code +1. Fields are `Option`.

```rust
let data = client.lookup("8.8.8.8", None, None).await?.data.unwrap();
println!("{}", data.ip); // 8.8.8.8

let geo = data.geo_location.as_ref().unwrap();
println!("{:?}", geo.country);        // Some("United States")
println!("{:?}", geo.country_code);   // Some("US")
println!("{:?}", geo.continent);
println!("{:?}", geo.continent_code);
println!("{:?}", geo.capital);
println!("{:?}", geo.region);
println!("{:?}", geo.region_code);
println!("{:?}", geo.city);
println!("{:?}", geo.postal_code);
println!("{:?}", geo.dial_code);      // Some("+1")
println!("{:?}", geo.is_in_eu);
println!("{:?}", geo.latitude);
println!("{:?}", geo.longitude);
println!("{:?}", geo.accuracy_radius);

let tz = data.timezone.as_ref().unwrap();
println!("{:?}", tz.time_zone); // Some("America/Chicago")
println!("{:?}", tz.abbr);
println!("{:?}", tz.offset);
println!("{:?}", tz.is_dst);
println!("{:?}", tz.utc);
println!("{:?}", tz.current_time);

let flag = data.flag.as_ref().unwrap();
println!("{:?}", flag.flag_icon);    // 🇺🇸
println!("{:?}", flag.flag_unicode);

let cur = data.currency.as_ref().unwrap();
println!("{:?}", cur.code);
println!("{:?}", cur.name_plural); // US dollars

let conn = data.connection.as_ref().unwrap();
println!("{:?}", conn.asn_number);      // 15169
println!("{:?}", conn.asn_org);         // Google LLC
println!("{:?}", conn.isp);
println!("{:?}", conn.org);
println!("{:?}", conn.domain);
println!("{:?}", conn.connection_type); // Corporate

let sec = data.security.as_ref().unwrap();
println!("{:?}", sec.is_vpn);
println!("{:?}", sec.is_tor);
println!("{:?}", sec.is_threat);

if let Some(ua) = &data.user_agent {
    println!("{:?}", ua.browser);
}

let me = client.me(None, None).await?;
println!("{:?}", me.data.as_ref().map(|d| &d.ip));

let bulk = client.bulk(&["8.8.8.8", "1.1.1.1"]).await?;
for row in bulk.data.and_then(|d| d.response_array).unwrap_or_default() {
    let ip = row.data.as_ref().map(|d| d.ip.as_str()).unwrap_or_default();
    if row.success {
        let country = row.data.as_ref().and_then(|d| d.geo_location.as_ref()).and_then(|g| g.country.as_deref());
        println!("{ip} {country:?}");
    } else {
        println!("{ip} {:?}", row.message);
    }
}
```

`format` and `fields` are `Option<&str>`. The format can be `json`, `xml`, or `csv`, and the field filter is a comma-separated list. For a CSV or XML lookup reply, `data.ip` holds the raw response text. JSON fallback, including self lookup responses, keeps the structured reply. A JSON failure still returns an error.

Bulk rows retain the server's order, including any repeated addresses it returns. Inspect each row's `success`. On failure, `message` contains the API's message or, if it is missing, the API error code. If the response includes both, the SDK exposes the message.

## API Reference

### `IPWhoClient::new(api_key) -> Result<Self, IpWhoError>`

`with_client(api_key, http, base_url) -> Self` uses the supplied reqwest client and appends endpoint paths to the gateway's base path. The base query is preserved. Use the supplied HTTP client to configure request timeouts.

### Migrating from 1.0.0

- Pass a nonempty API key. Both constructors trim surrounding whitespace. Handle `IpWhoError::Validation` from `new` for empty or invalid keys. The infallible `with_client` reports the same validation error when you make a request.
- Configure custom gateways to accept or forward `Authorization: Bearer <key>`. Gateways that require the SDK to add an `apiKey` query parameter must be updated before switching to 2.0.0.
- If a custom base URL previously contained a path or query that the SDK discarded, configure the base URL with only the prefix and query you want sent. Serve lookup endpoints under that prefix.
- Check each bulk row's `success` before using `data`. Flat responses now populate `data`. Legacy nested responses and Rust method signatures remain supported.

### Errors

`IpWhoError`: `Http`, `Api { status, message }`, `ApiLogical`, `Json`, `Url`, `Validation`.

## Type Definitions

```rust
pub struct GeoLocation {
    pub continent: Option<String>,
    pub continent_code: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub capital: Option<String>,
    pub region: Option<String>,
    pub region_code: Option<String>,
    pub city: Option<String>,
    pub postal_code: Option<String>,
    pub dial_code: Option<String>,
    pub is_in_eu: Option<bool>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy_radius: Option<f64>,
}
```

Serde renames match the live wire (`postal_Code`, `flag_Icon`, `isVpn`, `asn_number`, `name_plural`, …). Also `Timezone`, `Flag`, `Currency`, `Connection`, `Security`, `UserAgent`.

## Troubleshooting

- Key: [ipwho.org](https://www.ipwho.org).
- HTTP 403: SDK sends `ipwho-rust-sdk/2.0.0`.
- Most nested values are `Option`.

## Testing

```bash
cargo test
```

These tests need no API key: they run against a local stand-in server. For a live check, which uses lookups from your quota:

```bash
IPWHO_API_KEY=your_key cargo run --example smoke
```

The live check is `examples/smoke.rs`.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for changes in each release.

## License

MIT License — see [LICENSE](LICENSE).

## Support

- Documentation: [ipwho.org/docs](https://www.ipwho.org/docs)
- Contact: [ipwho.org/contact](https://www.ipwho.org/contact)
- GitHub Issues: [lavrox/SDK-IPWho-IP-Geolocation-Rust](https://github.com/lavrox/SDK-IPWho-IP-Geolocation-Rust/issues)
- Website: [ipwho.org](https://www.ipwho.org)

---

[IPWho](https://www.ipwho.org) — a [Lavrox](https://lavrox.com) network API.

[Lavrox](https://lavrox.com) — Independent API infrastructure. Lower latency, lower cost.
