//! 回源不占用 QUIC 接收循环。响应只回到原连接的原请求流。
use super::*;
use crate::website::h3_site;

pub(super) struct Complete {
    pub cid: [u8; CID],
    pub nonce: Arc<str>,
    pub stream: u64,
    pub result: Result<h3_site::Reply>,
}

pub(super) struct Stream {
    pub deadline: Instant,
    request: Option<h3_site::Request>,
    task: Option<tokio::task::JoinHandle<()>>,
    pub reply: Option<h3_site::Reply>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Stream {
    pub fn new(request: h3_site::Request) -> Self {
        Self {
            deadline: Instant::now() + Duration::from_secs(10),
            request: Some(request),
            task: None,
            reply: None,
        }
    }

    // Only FIN admits a request. A DATA frame instead cancels it before any origin I/O.
    pub fn finish(
        &mut self,
        cid: [u8; CID],
        nonce: Arc<str>,
        stream: u64,
        ip: IpAddr,
        tx: mpsc::Sender<Complete>,
    ) {
        let Some(request) = self.request.take() else {
            return;
        };
        self.task = Some(tokio::spawn(async move {
            let result = h3_site::serve(ip, request).await;
            let _ = tx
                .send(Complete {
                    cid,
                    nonce,
                    stream,
                    result,
                })
                .await;
        }));
    }

    pub fn write(
        &mut self,
        id: u64,
        http: &mut h3::Connection,
        conn: &mut quiche::Connection,
    ) -> Result<bool> {
        let Some(page) = self.reply.as_mut() else {
            return Ok(false);
        };
        if let Some(headers) = page.headers.as_ref() {
            match response_state(http.send_response(conn, id, headers, page.data.is_empty()))? {
                ResponseState::Blocked => return Ok(false),
                ResponseState::Cancelled => anyhow::bail!("page cancelled"),
                ResponseState::Sent => page.headers = None,
            }
        }
        if !page.data.is_empty() {
            let end = page.data.len().min(16384);
            match http.send_body(conn, id, &page.data[..end], end == page.data.len()) {
                Ok(n) => {
                    let _ = page.data.split_to(n);
                }
                Err(h3::Error::Done | h3::Error::StreamBlocked) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(page.data.is_empty())
    }
}
