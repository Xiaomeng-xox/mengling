//! 公开站点各传输共用的响应策略。仅根据已验证的内容计算分段和缓存标识。
use super::*;
use std::sync::atomic::{AtomicU16, Ordering};

static H3_PORT: AtomicU16 = AtomicU16::new(0);

pub(crate) fn advertise(port: u16) {
    H3_PORT.store(port, Ordering::Release);
}

pub(super) struct Output {
    pub headers: http::Response<()>,
    pub data: Bytes,
}

// 只实现单段。未知单位、多段和语法错误按普通 GET 处理。
pub(super) fn span(input: &str, size: usize) -> Option<Result<std::ops::Range<usize>, ()>> {
    let (unit, spec) = input.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (left, right) = spec.split_once('-')?;
    let number = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(s.parse::<usize>().unwrap_or(usize::MAX))
    };
    let (start, end) = if left.is_empty() {
        (size.saturating_sub(number(right)?), size)
    } else {
        let start = number(left)?;
        let end = if right.is_empty() {
            size
        } else {
            let last = number(right)?;
            if last < start {
                return None;
            }
            last.saturating_add(1).min(size)
        };
        (start, end)
    };
    Some(if start >= end {
        Err(())
    } else {
        Ok(start..end)
    })
}

pub(super) fn build(p: Page, head: bool, request: &HeaderMap) -> Result<Output> {
    let mut response = public_response(p.code, p.kind, p.length)?;
    let mut data = p.body;
    if let Some(range) = p.content_range {
        response.headers_mut().insert("content-range", range);
    }
    if p.code == StatusCode::OK || p.code == StatusCode::PARTIAL_CONTENT {
        let port = H3_PORT.load(Ordering::Acquire);
        if port > 0 {
            response
                .headers_mut()
                .insert("alt-svc", format!("h3=\":{port}\"; ma=60").parse()?);
        }
        response
            .headers_mut()
            .insert("accept-ranges", http::HeaderValue::from_static("bytes"));
        // A verified upstream slice is never hashed as if it were a whole entity.
        if !head && p.code == StatusCode::OK {
            let size = data.len();
            let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &data);
            let tag = format!("\"{}\"", hex::encode(hash.as_ref()));
            response.headers_mut().insert("etag", tag.parse()?);
            let unchanged = request
                .get_all("if-none-match")
                .iter()
                .filter_map(|h| h.to_str().ok())
                .flat_map(|s| s.split(','))
                .map(str::trim)
                .any(|s| s == "*" || s.strip_prefix("W/").unwrap_or(s) == tag);
            if unchanged {
                *response.status_mut() = StatusCode::NOT_MODIFIED;
                response.headers_mut().remove("content-length");
                data = Bytes::new();
            } else if request.get_all("range").iter().count() == 1
                && request.get_all("if-range").iter().count() <= 1
                && request
                    .get("if-range")
                    .is_none_or(|v| v.as_bytes() == tag.as_bytes())
                && let Some(range) = request
                    .get("range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| span(s, size))
            {
                let value = match range {
                    Ok(r) => {
                        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                        let value = format!("bytes {}-{}/{size}", r.start, r.end - 1);
                        // A slow receiver requesting a small slice must not pin the whole file.
                        data = if r.len() <= 65536 && size > 262144 {
                            Bytes::copy_from_slice(&data[r])
                        } else {
                            data.slice(r)
                        };
                        value
                    }
                    Err(()) => {
                        *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                        data = Bytes::new();
                        format!("bytes */{size}")
                    }
                };
                response
                    .headers_mut()
                    .insert("content-range", value.parse()?);
                response
                    .headers_mut()
                    .insert("content-length", data.len().into());
            }
        }
    }
    if head {
        data = Bytes::new();
    }
    Ok(Output {
        headers: response,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn single_range_bounds() {
        assert_eq!(span("bytes=0-0", 8), Some(Ok(0..1)));
        assert_eq!(span("bytes=3-", 8), Some(Ok(3..8)));
        assert_eq!(span("bytes=-3", 8), Some(Ok(5..8)));
        assert_eq!(span("bytes=-0", 8), Some(Err(())));
        assert_eq!(span("bytes=0-4", 0), Some(Err(())));
        assert_eq!(span("bytes=8-", 8), Some(Err(())));
        assert_eq!(
            span("bytes=4-99999999999999999999999999", 8),
            Some(Ok(4..8))
        );
        for bad in [
            "bytes=-",
            "bytes=5-2",
            "bytes=1-2,4-5",
            "bytes=+2-3",
            "items=0-1",
        ] {
            assert_eq!(span(bad, 8), None);
        }
    }
    #[test]
    fn validators_and_head() {
        let page = || Page {
            code: StatusCode::OK,
            kind: http::HeaderValue::from_static("video/webm"),
            body: Bytes::from_static(b"abcdef"),
            length: Some(6),
            content_range: None,
        };
        let mut h = HeaderMap::new();
        h.insert("range", "bytes=-2".parse().unwrap());
        let r = build(page(), false, &h).unwrap();
        assert_eq!(r.headers.status(), 206);
        assert_eq!(r.data.as_ref(), b"ef");
        let tag = r.headers.headers()["etag"].clone();
        h.insert("if-range", "\"old\"".parse().unwrap());
        assert_eq!(build(page(), false, &h).unwrap().headers.status(), 200);
        h.insert("if-none-match", tag);
        let r = build(page(), false, &h).unwrap();
        assert_eq!(r.headers.status(), 304);
        assert!(r.data.is_empty());
        let r = build(page(), true, &HeaderMap::new()).unwrap();
        assert_eq!(r.headers.headers()["content-length"], "6");
        assert!(r.data.is_empty());
    }
}
