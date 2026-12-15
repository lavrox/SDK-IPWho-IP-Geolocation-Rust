//! Runs against a local stand-in server that replays recorded API responses.
//! No API key and no network access are needed.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use ipwho_sdk::{IPWhoClient, IpWhoError};
use reqwest::{StatusCode, Url};

const KEY: &str = "sk.test_secret_value";
const LOOKUP: &str = include_str!("fixtures/lookup.json");
const NULL_CURRENCY: &str = include_str!("fixtures/lookup-null-currency.json");
const BULK: &str = include_str!("fixtures/bulk.json");

#[derive(Debug)]
struct Recorded {
    target: String,
    authorization: Option<String>,
}

struct Stub {
    url: Url,
    reply: Arc<Mutex<(u16, &'static str, String)>>,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

impl Stub {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let reply = Arc::new(Mutex::new((200, "application/json", LOOKUP.to_owned())));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (thread_reply, thread_requests) = (reply.clone(), requests.clone());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let target = line.split_whitespace().nth(1).unwrap_or("").to_owned();
                let mut authorization = None;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = header.split_once(':') {
                        if name.eq_ignore_ascii_case("authorization") {
                            authorization = Some(value.trim().to_owned());
                        }
                    }
                }
                thread_requests.lock().unwrap().push(Recorded {
                    target,
                    authorization,
                });
                let (status, content_type, body) = thread_reply.lock().unwrap().clone();
                write!(
                    stream,
                    "HTTP/1.1 {status} Test\r\nContent-Type: {content_type}\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        Self {
            url,
            reply,
            requests,
        }
    }

    fn reply(&self, status: u16, body: &str) {
        self.reply_with_content_type(status, "application/json", body);
    }

    fn reply_with_content_type(&self, status: u16, content_type: &'static str, body: &str) {
        *self.reply.lock().unwrap() = (status, content_type, body.to_owned());
    }

    fn client(&self, key: &str) -> IPWhoClient {
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        IPWhoClient::with_client(key, http, self.url.clone())
    }

    fn targets(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.target.clone())
            .collect()
    }
}

#[tokio::test]
async fn key_is_in_the_header_and_never_in_the_url() {
    let stub = Stub::start();
    let client = stub.client(KEY);
    client.lookup("8.8.8.8", None, None).await.unwrap();
    client.me(None, None).await.unwrap();
    stub.reply(200, BULK);
    client.bulk(&["8.8.8.8", "1.1.1.1"]).await.unwrap();

    let requests = stub.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    for request in requests.iter() {
        assert_eq!(
            request.authorization.as_deref(),
            Some("Bearer sk.test_secret_value")
        );
        assert!(!request.target.contains(KEY), "{}", request.target);
        assert!(!request.target.contains('?'), "{}", request.target);
    }
}

#[tokio::test]
async fn lookup_maps_the_response() {
    let stub = Stub::start();
    let data = stub
        .client(KEY)
        .lookup("8.8.8.8", None, None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(stub.targets(), ["/ip/8.8.8.8"]);
    assert_eq!(data.ip, "8.8.8.8");
    let geo = data.geo_location.unwrap();
    assert_eq!(geo.country.as_deref(), Some("United States"));
    assert_eq!(geo.country_code.as_deref(), Some("US"));
    assert_eq!(geo.dial_code.as_deref(), Some("+1"));
    assert_eq!(data.connection.unwrap().asn_number, Some(15169));
    assert_eq!(data.currency.unwrap().code.as_deref(), Some("USD"));
}

#[tokio::test]
async fn lookup_accepts_a_null_currency() {
    let stub = Stub::start();
    stub.reply(200, NULL_CURRENCY);
    let data = stub
        .client(KEY)
        .lookup("1.1.1.1", None, None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(data.ip, "1.1.1.1");
    assert!(data.currency.is_none());
}

#[tokio::test]
async fn bulk_returns_the_data_for_every_address() {
    let stub = Stub::start();
    stub.reply(200, BULK);
    let ips = ["8.8.8.8", "1.1.1.1", "192.168.0.1", "9.9.9.9"];
    let rows = stub
        .client(KEY)
        .bulk(&ips)
        .await
        .unwrap()
        .data
        .unwrap()
        .response_array
        .unwrap();
    assert_eq!(rows.len(), 4);
    for (row, ip) in rows.iter().zip(ips) {
        assert_eq!(row.data.as_ref().unwrap().ip, ip);
    }

    let first = rows[0].data.as_ref().unwrap();
    assert!(rows[0].success);
    assert_eq!(
        first.geo_location.as_ref().unwrap().country.as_deref(),
        Some("United States")
    );
    assert_eq!(first.connection.as_ref().unwrap().asn_number, Some(15169));

    assert!(rows[1].success);
    assert!(rows[1].data.as_ref().unwrap().currency.is_none());

    assert!(!rows[2].success);
    assert!(rows[2].data.as_ref().unwrap().geo_location.is_none());
    assert_eq!(
        rows[2].message.as_deref(),
        Some("Reserved range/Invalid IP address")
    );

    assert!(!rows[3].success);
    assert!(rows[3].message.as_deref().unwrap().contains("quota"));
}

#[tokio::test]
async fn fields_and_raw_formats() {
    let stub = Stub::start();
    let client = stub.client(KEY);
    client
        .lookup("8.8.8.8", Some("json"), Some("geoLocation,timezone"))
        .await
        .unwrap();
    stub.reply_with_content_type(200, "text/csv", "ip,8.8.8.8");
    let raw = client.lookup("8.8.8.8", Some("csv"), None).await.unwrap();
    assert_eq!(raw.data.unwrap().ip, "ip,8.8.8.8");
    assert_eq!(
        stub.targets(),
        [
            "/ip/8.8.8.8?get=geoLocation%2Ctimezone",
            "/ip/8.8.8.8?format=csv"
        ]
    );
}

#[tokio::test]
async fn http_errors_carry_the_status() {
    let stub = Stub::start();
    let client = stub.client(KEY);
    for status in [401u16, 404, 429] {
        stub.reply(status, r#"{"success":false,"message":"nope"}"#);
        match client.lookup("8.8.8.8", None, None).await {
            Err(IpWhoError::Api {
                status: got,
                message,
            }) => {
                assert_eq!(got, StatusCode::from_u16(status).unwrap());
                assert_eq!(message, "nope");
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }
}

#[tokio::test]
async fn auth_errors_keep_the_api_error_code() {
    let stub = Stub::start();
    stub.reply(401, r#"{"error":"invalid_api_key"}"#);
    match stub.client(KEY).lookup("8.8.8.8", None, None).await {
        Err(IpWhoError::Api { message, .. }) => assert_eq!(message, "invalid_api_key"),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn a_json_reply_is_parsed_even_when_another_format_was_asked_for() {
    // The API ignores `format` on /me and answers in JSON.
    let stub = Stub::start();
    let data = stub
        .client(KEY)
        .me(Some("csv"), None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(data.ip, "8.8.8.8");
    assert_eq!(
        data.geo_location.unwrap().country.as_deref(),
        Some("United States")
    );
}

#[tokio::test]
async fn connection_failure_does_not_reveal_the_key() {
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let client = IPWhoClient::with_client(KEY, http, Url::parse("http://127.0.0.1:1").unwrap());
    let error = client.lookup("8.8.8.8", None, None).await.unwrap_err();
    assert!(matches!(error, IpWhoError::Http(_)));
    assert!(!format!("{error} {error:?}").contains(KEY));
}

#[tokio::test]
async fn surrounding_whitespace_in_the_key_is_trimmed() {
    let stub = Stub::start();
    stub.client("  sk.test_secret_value\n")
        .lookup("8.8.8.8", None, None)
        .await
        .unwrap();
    let requests = stub.requests.lock().unwrap();
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some("Bearer sk.test_secret_value")
    );
}

#[test]
fn a_bad_key_is_rejected_without_repeating_it() {
    let error = IPWhoClient::new("sk.secret_part\nmore").unwrap_err();
    assert!(!error.to_string().contains("secret_part"));
    assert!(IPWhoClient::new("  \n").is_err());
}

#[tokio::test]
async fn gateway_prefix_and_query_are_preserved_for_all_endpoints() {
    let stub = Stub::start();
    let mut base = stub.url.clone();
    base.set_path("/edge/region/");
    base.set_query(Some("tenant=a%2Fb&tenant=second"));
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let client = IPWhoClient::with_client(KEY, http, base);

    client
        .lookup("2001:db8::1", Some("json"), Some("timezone"))
        .await
        .unwrap();
    client.me(None, None).await.unwrap();
    stub.reply(200, BULK);
    client
        .bulk(&["8.8.8.8", "1.1.1.1", "8.8.8.8"])
        .await
        .unwrap();

    assert_eq!(
        stub.targets(),
        [
            "/edge/region/ip/2001:db8::1?tenant=a%2Fb&tenant=second&get=timezone",
            "/edge/region/me?tenant=a%2Fb&tenant=second",
            "/edge/region/bulk/8.8.8.8,1.1.1.1,8.8.8.8?tenant=a%2Fb&tenant=second",
        ]
    );
}

#[tokio::test]
async fn json_failures_are_reported_when_csv_or_xml_was_requested() {
    let stub = Stub::start();
    let client = stub.client(KEY);
    stub.reply_with_content_type(
        200,
        "text/plain",
        r#"{"success":false,"error":"invalid_ip"}"#,
    );
    assert!(matches!(
        client.lookup("8.8.8.8", Some("CSV"), None).await,
        Err(IpWhoError::ApiLogical(message)) if message == "invalid_ip"
    ));
    stub.reply_with_content_type(200, "application/problem+json; charset=utf-8", "{broken");
    assert!(matches!(
        client.me(Some("xml"), None).await,
        Err(IpWhoError::Json(_))
    ));

    stub.reply_with_content_type(200, "application/xml", "<response>8.8.8.8</response>\n");
    let raw = client.lookup("8.8.8.8", Some("xml"), None).await.unwrap();
    assert_eq!(raw.data.unwrap().ip, "<response>8.8.8.8</response>\n");
}

#[tokio::test]
async fn bulk_keeps_legacy_rows_duplicate_order_and_error_code_fallback() {
    let stub = Stub::start();
    stub.reply(
        200,
        r#"{"success":true,"data":{"responseArray":[
        {"success":true,"data":{"ip":"1.1.1.1","currency":null}},
        {"success":false,"ip":"8.8.8.8","error":"rate_limit_exceeded"},
        {"success":true,"ip":"1.1.1.1","timezone":null},
        {"success":false,"data":null,"error":"invalid_ip"}
    ]}}"#,
    );
    let client = stub.client(KEY);
    let response = client
        .bulk(&["1.1.1.1", "8.8.8.8", "1.1.1.1", "9.9.9.9"])
        .await
        .unwrap();
    let wire = serde_json::to_value(&response).unwrap();
    let rows = response.data.unwrap().response_array.unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row.data.as_ref().map(|data| data.ip.as_str()))
            .collect::<Vec<_>>(),
        [Some("1.1.1.1"), Some("8.8.8.8"), Some("1.1.1.1"), None]
    );
    assert!(rows[0].data.as_ref().unwrap().currency.is_none());
    assert!(!rows[1].success);
    assert_eq!(rows[1].message.as_deref(), Some("rate_limit_exceeded"));
    assert_eq!(rows[3].message.as_deref(), Some("invalid_ip"));
    assert_eq!(wire["data"]["responseArray"][2]["data"]["ip"], "1.1.1.1");

    stub.reply(200, r#"{"success":false,"error":"daily_quota_exceeded"}"#);
    assert!(matches!(
        client.bulk(&["1.1.1.1"]).await,
        Err(IpWhoError::ApiLogical(message)) if message == "daily_quota_exceeded"
    ));
    stub.reply(
        200,
        r#"{"success":true,"data":{"responseArray":[{"success":"true","ip":"1.1.1.1"}]}}"#,
    );
    assert!(matches!(
        client.bulk(&["1.1.1.1"]).await,
        Err(IpWhoError::Json(_))
    ));
}

#[test]
fn optional_bulk_array_accepts_missing_and_null() {
    for json in ["{}", r#"{"responseArray":null}"#] {
        let data: ipwho_sdk::BulkData = serde_json::from_str(json).unwrap();
        assert!(data.response_array.is_none());
        assert_eq!(
            serde_json::to_string(&data).unwrap(),
            r#"{"responseArray":null}"#
        );
    }
}

#[tokio::test]
async fn client_debug_and_echoed_errors_redact_the_key() {
    let stub = Stub::start();
    let client = stub.client(KEY);
    assert!(!format!("{client:?} {client:#?}").contains(KEY));

    for (status, body) in [
        (401, format!(r#"{{"message":"Bad key {KEY}"}}"#)),
        (502, format!("gateway rejected {KEY}")),
        (
            200,
            format!(r#"{{"success":false,"message":"Bad key {KEY}"}}"#),
        ),
        (200, format!(r#"{{"success":"{KEY}"}}"#)),
    ] {
        stub.reply(status, &body);
        let error = client.me(None, None).await.unwrap_err();
        let diagnostics = format!("{error} {error:?}");
        assert!(diagnostics.contains("[REDACTED]"));
        assert!(!diagnostics.contains(KEY));
    }
}

#[tokio::test]
async fn infallible_constructor_defers_key_validation_until_a_request() {
    let stub = Stub::start();
    for key in [" ", "sk.secret\nmore", "sk.secret\tmore"] {
        let client = stub.client(key);
        let error = client.me(None, None).await.unwrap_err();
        assert!(matches!(error, IpWhoError::Validation(_)));
        assert!(!format!("{error:?}").contains("sk.secret"));
    }
    assert!(stub.targets().is_empty());
}
