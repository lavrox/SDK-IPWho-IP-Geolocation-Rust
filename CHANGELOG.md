# Changelog

## [2.0.0] - Unreleased

### Breaking behavior

- Requests authenticate with `Authorization: Bearer`. Custom gateways must accept or forward that header.
- `IPWhoClient::new` rejects empty or invalid keys at construction. `with_client` remains infallible and validates on the first request. Both trim surrounding whitespace.
- A custom base URL's path and query are now used. Check gateway configurations that relied on those components being discarded.

### Fixed

- Bulk lookups decode flat and legacy nested rows, preserve response order, and surface row error codes when no message is supplied.
- CSV and XML lookups return raw text. JSON fallback remains structured, and JSON failure envelopes return errors even when another format was requested.
- Client debug output and returned errors redact the API key. The SDK User-Agent follows the crate version.

## [1.0.0] - 2026-08-15

Initial release of the official IPWho Rust SDK.

- `lookup` — look up geolocation for a single IP address
- `me` — look up geolocation for the caller IP
- `bulk` — look up geolocation for multiple IP addresses
