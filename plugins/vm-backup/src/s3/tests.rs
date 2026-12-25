#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

// The examples in AWS's "Signature Calculations for the Authorization
// Header: Transferring Payload in a Single Chunk (AWS Signature Version 4)",
// for Amazon S3.
const ACCESS: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const TIME: i64 = 1_369_353_600; // 2013-05-24T00:00:00Z

fn example() -> Endpoint {
    Endpoint {
        host: "examplebucket.s3.amazonaws.com".to_owned(),
        port: None,
        region: "us-east-1".to_owned(),
        bucket: "examplebucket".to_owned(),
    }
}

fn signature(r: &Request) -> &str {
    let auth = &r
        .headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .unwrap()
        .1;
    auth.rsplit("Signature=").next().unwrap()
}

fn bare(method: Method, path: &str, query: &[(&str, &str)]) -> Request {
    Request {
        method,
        path: path.to_owned(),
        query: query
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        headers: Vec::new(),
        payload_sha256: EMPTY_SHA256.to_owned(),
        length: 0,
    }
}

#[test]
fn aws_get_object_example() {
    let mut r = bare(Method::Get, "/test.txt", &[]);
    r.headers.push(("range".to_owned(), "bytes=0-9".to_owned()));
    r.sign(&example(), &Credentials::new(ACCESS, SECRET), TIME)
        .unwrap();
    assert_eq!(
        signature(&r),
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
    let auth = &r
        .headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .unwrap()
        .1;
    assert!(auth.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
         SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature="
    ));
}

#[test]
fn aws_put_object_example() {
    let body = b"Welcome to Amazon S3.";
    let mut r = bare(
        Method::Put,
        &format!("/{}", uri_encode("test$file.text", true)),
        &[],
    );
    r.payload_sha256 = sha256_hex(body);
    r.length = body.len();
    r.headers.push((
        "date".to_owned(),
        "Fri, 24 May 2013 00:00:00 GMT".to_owned(),
    ));
    r.headers.push((
        "x-amz-storage-class".to_owned(),
        "REDUCED_REDUNDANCY".to_owned(),
    ));
    r.sign(&example(), &Credentials::new(ACCESS, SECRET), TIME)
        .unwrap();
    assert_eq!(r.path, "/test%24file.text");
    assert_eq!(
        signature(&r),
        "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
    );
}

#[test]
fn aws_get_bucket_lifecycle_example() {
    let mut r = bare(Method::Get, "/", &[("lifecycle", "")]);
    r.sign(&example(), &Credentials::new(ACCESS, SECRET), TIME)
        .unwrap();
    assert_eq!(
        signature(&r),
        "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
    );
}

#[test]
fn aws_list_objects_example() {
    let mut r = bare(Method::Get, "/", &[("prefix", "J"), ("max-keys", "2")]);
    assert_eq!(r.query_string(), "max-keys=2&prefix=J");
    r.sign(&example(), &Credentials::new(ACCESS, SECRET), TIME)
        .unwrap();
    assert_eq!(
        signature(&r),
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
    );
}

fn minio() -> Endpoint {
    Endpoint {
        host: "s3.example.net".to_owned(),
        port: Some(9000),
        region: "us-east-1".to_owned(),
        bucket: "backups".to_owned(),
    }
}

#[test]
fn requests_are_path_style() {
    let e = minio();
    let put = Request::put(&e, "nl/chunks/ab/ab01", b"x");
    assert_eq!(put.path, "/backups/nl/chunks/ab/ab01");
    assert_eq!(put.length, 1);
    let mut list = Request::list(&e, "nl/backups/vm-1/", Some("a b+c"));
    assert_eq!(
        list.query_string(),
        "continuation-token=a%20b%2Bc&list-type=2&max-keys=1000&prefix=nl%2Fbackups%2Fvm-1%2F"
    );
    list.sign(&e, &Credentials::new("k", "s"), TIME).unwrap();
    let head = list.http_head();
    assert!(head.starts_with(
        "GET /backups?continuation-token=a%20b%2Bc&list-type=2&max-keys=1000&prefix=nl%2Fbackups%2Fvm-1%2F HTTP/1.1\r\n"
    ));
    assert!(head.contains("\r\nhost: s3.example.net:9000\r\n"));
    assert!(head.ends_with("\r\n\r\n"));
    assert!(!head.contains("content-length"));
    let mut new = Request::put_new(&e, "nl/config", b"cfg");
    new.sign(&e, &Credentials::new("k", "s"), TIME).unwrap();
    let head = new.http_head();
    assert!(head.contains("\r\nif-none-match: *\r\n"));
    assert!(head.contains("\r\ncontent-length: 3\r\n"));
    assert!(head.contains("SignedHeaders=host;if-none-match;x-amz-content-sha256;x-amz-date,"));
}

#[test]
fn signing_twice_replaces_the_signature() {
    let e = minio();
    let mut r = Request::get(&e, "nl/config");
    r.sign(&e, &Credentials::new("k", "s"), TIME).unwrap();
    r.sign(&e, &Credentials::new("k", "s"), TIME + 1).unwrap();
    assert_eq!(
        r.headers
            .iter()
            .filter(|(k, _)| k == "authorization")
            .count(),
        1
    );
    assert_eq!(
        r.headers.iter().filter(|(k, _)| k == "x-amz-date").count(),
        1
    );
}

#[test]
fn endpoint_checks() {
    let mut e = minio();
    assert_eq!(e.check(), Ok(()));
    e.host = "evil\r\nx: y".to_owned();
    assert_eq!(e.check(), Err(S3Error::Config("host")));
    // A port in the host would be sent twice.
    for host in ["s3.example.net:9000", "::1", "[::1", "[]", "[s3]"] {
        e.host = host.to_owned();
        assert_eq!(e.check(), Err(S3Error::Config("host")), "{host}");
    }
    e.host = "[fd00::1]".to_owned();
    assert_eq!(e.check(), Ok(()));
    assert_eq!(e.host_header(), "[fd00::1]:9000");
    e = minio();
    e.bucket = "Backups".to_owned();
    assert_eq!(e.check(), Err(S3Error::Config("bucket")));
    e = minio();
    e.region = String::new();
    assert_eq!(e.check(), Err(S3Error::Config("region")));
    e = minio();
    e.port = Some(443);
    assert_eq!(e.host_header(), "s3.example.net");
    let mut r = Request::get(&e, "k");
    e.host = String::new();
    assert!(r.sign(&e, &Credentials::new("k", "s"), TIME).is_err());
}

#[test]
fn keys_that_would_break_the_header_are_refused() {
    let mut r = Request::get(&minio(), "k");
    for (access, secret, what) in [
        ("AKIA\n", "s", "access key"),
        ("AKIA\r\nx: y", "s", "access key"),
        ("", "s", "access key"),
        ("AKIA", "s\n", "secret key"),
        ("AKIA", "", "secret key"),
    ] {
        assert_eq!(
            r.sign(&minio(), &Credentials::new(access, secret), TIME),
            Err(S3Error::Config(what))
        );
    }
    assert!(r.headers.is_empty());
}

#[test]
fn secrets_do_not_print() {
    let c = Credentials::new("AKIA", "very-secret");
    assert!(!format!("{c:?}").contains("very-secret"));
}

#[test]
fn dates() {
    assert_eq!(amz_date(0).unwrap(), "19700101T000000Z");
    assert_eq!(amz_date(TIME).unwrap(), "20130524T000000Z");
    assert_eq!(amz_date(1_766_534_400 + 3661).unwrap(), "20251224T010101Z");
    assert_eq!(amz_date(951_782_400).unwrap(), "20000229T000000Z");
    assert_eq!(amz_date(-1), Err(S3Error::Time));
}

#[test]
fn lists() {
    let page = br#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>backups</Name><Prefix>nl/</Prefix><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>true</IsTruncated><Contents><Key>nl/a&amp;b</Key><LastModified>2026-12-23T00:00:00.000Z</LastModified><Size>5</Size></Contents><Contents><Key>nl/c</Key><LastModified>2026-12-23T00:00:01Z</LastModified><Size>1</Size></Contents><NextContinuationToken>1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=</NextContinuationToken></ListBucketResult>"#;
    let got = parse_list(page).unwrap();
    let keys: Vec<&str> = got.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, ["nl/a&b", "nl/c"]);
    assert_eq!(got.objects[0].modified, 1_797_984_000);
    assert_eq!(
        got.next.as_deref(),
        Some("1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=")
    );
    let last = br"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
    assert_eq!(parse_list(last).unwrap(), ListPage::default());
    let cut = br"<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>";
    assert!(parse_list(cut).is_err());
    let no_flag = br"<ListBucketResult><Contents><Key>a</Key><LastModified>2026-12-23T00:00:00Z</LastModified></Contents></ListBucketResult>";
    assert!(parse_list(no_flag).is_err());
    let bad = br"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a&bogus;</Key><LastModified>2026-12-23T00:00:00Z</LastModified></Contents></ListBucketResult>";
    assert!(parse_list(bad).is_err());
    assert!(parse_list(b"<Error><Code>AccessDenied</Code></Error>").is_err());
    let markup = br"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a<b/>&amp;c</Key><LastModified>2026-12-23T00:00:00Z</LastModified></Contents></ListBucketResult>";
    assert!(parse_list(markup).is_err());
    let refs = br"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>&#x41;&#66;</Key><LastModified>1970-01-01T00:00:00.5Z</LastModified></Contents></ListBucketResult>";
    let got = parse_list(refs).unwrap();
    assert_eq!(got.objects[0].key, "AB");
    assert_eq!(got.objects[0].modified, 0);
    let undated = br"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a</Key></Contents></ListBucketResult>";
    assert!(parse_list(undated).is_err());
}

#[test]
fn statuses() {
    assert_eq!(check_status(200, b""), Ok(()));
    assert_eq!(check_status(204, b""), Ok(()));
    assert_eq!(check_status(404, b""), Err(S3Error::Status(404, None)));
    assert_eq!(
        check_status(
            412,
            b"<?xml version=\"1.0\"?><Error><Code>PreconditionFailed</Code><Message>x</Message></Error>"
        ),
        Err(S3Error::Status(412, Some("PreconditionFailed".to_owned())))
    );
    assert_eq!(
        check_status(500, b"<Error><Code>a\r\nb</Code></Error>"),
        Err(S3Error::Status(500, None))
    );
}

#[test]
fn times() {
    assert_eq!(
        parse_iso8601("2026-12-23T00:00:00.000Z"),
        Some(1_797_984_000)
    );
    assert_eq!(parse_iso8601("2000-02-29T12:00:00Z"), Some(951_825_600));
    assert_eq!(parse_iso8601("2026-02-29T00:00:00Z"), None);
    assert_eq!(parse_iso8601("2026-12-23T24:00:00Z"), None);
    assert_eq!(parse_iso8601("2026-12-23T00:00:00+01:00"), None);
    assert_eq!(parse_iso8601("2026-12-23T00:00:00.x0Z"), None);
    assert_eq!(parse_iso8601("1969-12-31T23:59:59Z"), None);
    assert_eq!(
        parse_http_date("Wed, 23 Dec 2026 21:34:17 GMT"),
        Some(1_797_984_000 + 21 * 3600 + 34 * 60 + 17)
    );
    assert_eq!(parse_http_date("Wed, 23 Dec 2026 21:34:17 UTC"), None);
    assert_eq!(parse_http_date("Wed, 31 Feb 2026 00:00:00 GMT"), None);
    assert_eq!(parse_http_date("Wednesday, 23-Dec-26 21:34:17 GMT"), None);
    for t in [0, 951_825_600, 1_766_534_461, 253_402_300_799] {
        let d = amz_date(t).unwrap();
        let iso = format!(
            "{}-{}-{}T{}:{}:{}Z",
            &d[0..4],
            &d[4..6],
            &d[6..8],
            &d[9..11],
            &d[11..13],
            &d[13..15]
        );
        assert_eq!(parse_iso8601(&iso), Some(t), "{iso}");
    }
}

// AWS's "Authenticating Requests: Using Query Parameters (AWS Signature
// Version 4)", its example GET of test.txt for 86400 s.
#[test]
fn aws_presigned_url_example() {
    let r = bare(Method::Get, "/test.txt", &[]);
    let url = r
        .presign(&example(), &Credentials::new(ACCESS, SECRET), TIME, 86400)
        .unwrap();
    assert_eq!(
        url,
        "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
         &X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\
         &X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    );
}

#[test]
fn a_presigned_part_signs_its_checksum_and_its_query() {
    let mut r = bare(
        Method::Put,
        "/examplebucket/images/abc",
        &[("partNumber", "2"), ("uploadId", "x~1")],
    );
    r.headers
        .push(("x-amz-checksum-sha256".to_owned(), "AAAA".to_owned()));
    let creds = Credentials::new(ACCESS, SECRET);
    let url = r.presign(&example(), &creds, TIME, 900).unwrap();
    assert!(url.contains("partNumber=2&uploadId=x~1"), "{url}");
    assert!(
        url.contains("X-Amz-SignedHeaders=host%3Bx-amz-checksum-sha256"),
        "{url}"
    );
    // Another checksum is another signature.
    let mut other = r.clone();
    other.headers[0].1 = "BBBB".to_owned();
    assert_ne!(other.presign(&example(), &creds, TIME, 900).unwrap(), url);
    // Expiry in S3's range only.
    assert!(r.presign(&example(), &creds, TIME, 0).is_err());
    assert!(r.presign(&example(), &creds, TIME, 604_801).is_err());
    let mut post = bare(
        Method::Post,
        "/examplebucket/images/abc",
        &[("uploads", "")],
    );
    post.headers.clear();
    assert!(
        post.presign(&example(), &creds, TIME, 900)
            .unwrap()
            .contains("uploads=&")
    );
}
