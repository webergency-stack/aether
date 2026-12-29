//! RFC 9113 HTTP/2 server implementation over split `ConnStream` (TLS 1.3 ALPN `h2` or TCP).
//!
//! Architecture:
//! - Reader loop parses incoming frames, enforces `SETTINGS_MAX_CONCURRENT_STREAMS = 128`,
//!   assembles `HEADERS` + `CONTINUATION`, validates pseudo-headers & RFC 9113 §8.2 rules,
//!   sends connection + stream `WINDOW_UPDATE`, replies `PING ACK` & `SETTINGS ACK`,
//!   handles `RST_STREAM` & `GOAWAY`, and spawns each complete request via `rt::spawn`.
//! - Stream tasks acquire send budget from `FlowControl` (race-free waiter queue, zero
//!   lost wakeups) *before* sending bounded `DATA` frames to the writer task, avoiding
//!   head-of-line blocking and deadlocks across multiplexed streams.
//! - Writer task batches outbound frames over `mpsc::Receiver` to `ConnWrite`.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::future::Future;
use std::io::{Read, Seek, SeekFrom};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use webergency_stack_core::rt;
use webergency_stack_core::rt::sync::mpsc;

use crate::acme::Http01ChallengeStore;
use crate::coordinator::IngressCoordinator;
use crate::hpack::{DEFAULT_HEADER_TABLE_SIZE, HpackDecoder, HpackEncoder};
use crate::proxy::{
    ConnRead, ConnStream, ConnWrite, DEFAULT_MAX_BODY_BYTES, IncomingRequest, MAX_HEADER_BYTES,
    PoolReturn, ProcessOutcome, ProxyConfig, REQUEST_BODY_REPLAY_BUFFER_BYTES, ResponseBody,
    STREAM_BUF_SIZE, UPSTREAM_TIMEOUT, acquire_upstream_for_streaming,
    build_upstream_request_head, process_request, read_and_build_upstream_response,
};

/// RFC 9113 §3.4 client connection preface.
pub const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// HTTP/2 frame type identifiers.
pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_PRIORITY: u8 = 0x2;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

/// HTTP/2 frame flags.
pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;
pub const FLAG_PADDED: u8 = 0x8;
pub const FLAG_PRIORITY: u8 = 0x20;

/// HTTP/2 SETTINGS parameter identifiers.
pub const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x1;
pub const SETTINGS_ENABLE_PUSH: u16 = 0x2;
pub const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x3;
pub const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
pub const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;
#[allow(dead_code)]
pub const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x6;

/// HTTP/2 error codes (RFC 9113 §7).
pub const ERR_NO_ERROR: u32 = 0x0;
pub const ERR_PROTOCOL_ERROR: u32 = 0x1;
pub const ERR_INTERNAL_ERROR: u32 = 0x2;
pub const ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
pub const ERR_STREAM_CLOSED: u32 = 0x5;
pub const ERR_FRAME_SIZE_ERROR: u32 = 0x6;
pub const ERR_REFUSED_STREAM: u32 = 0x7;
pub const ERR_CANCEL: u32 = 0x8;
pub const ERR_COMPRESSION_ERROR: u32 = 0x9;

/// Protocol defaults and server-advertised settings.
pub const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535;
pub const SERVER_MAX_CONCURRENT_STREAMS: usize = 128;
pub const SERVER_INITIAL_WINDOW_SIZE: u32 = 262_144; // 256 KiB per-stream window
pub const SERVER_CONN_INITIAL_WINDOW_SIZE: u32 = 2 * 1024 * 1024; // 2 MiB connection window
pub const SERVER_MAX_FRAME_SIZE: u32 = 16_384;
const MAX_FRAME_SIZE_LIMIT: u32 = 16_777_215;
const MAX_ALLOWED_WINDOW: i64 = 0x7fff_ffff;
const FRAME_HEADER_LEN: usize = 9;
const OUTBOUND_QUEUE_CAPACITY: usize = 256;
const WRITE_BATCH_TARGET: usize = 64 * 1024;
const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// A single decoded HTTP/2 frame.
#[derive(Debug, Clone)]
pub struct H2Frame {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

impl H2Frame {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let len = self.payload.len();
        out.reserve(FRAME_HEADER_LEN + len);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.push(self.frame_type);
        out.push(self.flags);
        let sid = self.stream_id & 0x7fff_ffff;
        out.extend_from_slice(&sid.to_be_bytes());
        out.extend_from_slice(&self.payload);
    }

    pub fn settings(params: &[(u16, u32)]) -> Self {
        let mut payload = Vec::with_capacity(params.len() * 6);
        for &(id, val) in params {
            payload.extend_from_slice(&id.to_be_bytes());
            payload.extend_from_slice(&val.to_be_bytes());
        }
        Self {
            frame_type: FRAME_SETTINGS,
            flags: 0,
            stream_id: 0,
            payload,
        }
    }

    pub fn settings_ack() -> Self {
        Self {
            frame_type: FRAME_SETTINGS,
            flags: FLAG_ACK,
            stream_id: 0,
            payload: Vec::new(),
        }
    }

    pub fn ping_ack(opaque: [u8; 8]) -> Self {
        Self {
            frame_type: FRAME_PING,
            flags: FLAG_ACK,
            stream_id: 0,
            payload: opaque.to_vec(),
        }
    }

    pub fn window_update(stream_id: u32, increment: u32) -> Self {
        let inc = increment & 0x7fff_ffff;
        Self {
            frame_type: FRAME_WINDOW_UPDATE,
            flags: 0,
            stream_id,
            payload: inc.to_be_bytes().to_vec(),
        }
    }

    pub fn rst_stream(stream_id: u32, error_code: u32) -> Self {
        Self {
            frame_type: FRAME_RST_STREAM,
            flags: 0,
            stream_id,
            payload: error_code.to_be_bytes().to_vec(),
        }
    }

    pub fn goaway(last_stream_id: u32, error_code: u32) -> Self {
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&(last_stream_id & 0x7fff_ffff).to_be_bytes());
        payload.extend_from_slice(&error_code.to_be_bytes());
        Self {
            frame_type: FRAME_GOAWAY,
            flags: 0,
            stream_id: 0,
            payload,
        }
    }

    pub fn headers(stream_id: u32, block: Vec<u8>, end_stream: bool) -> Self {
        let mut flags = FLAG_END_HEADERS;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        Self {
            frame_type: FRAME_HEADERS,
            flags,
            stream_id,
            payload: block,
        }
    }

    pub fn data(stream_id: u32, data: Vec<u8>, end_stream: bool) -> Self {
        Self {
            frame_type: FRAME_DATA,
            flags: if end_stream { FLAG_END_STREAM } else { 0 },
            stream_id,
            payload: data,
        }
    }
}

enum FrameRead {
    Frame(H2Frame),
    Eof,
    ShutdownTick,
}

async fn read_frame(
    reader: &mut ConnRead,
    max_frame_size: u32,
    timeout: Duration,
    shutdown_check: &(dyn Fn() -> bool + Send + Sync),
) -> Result<FrameRead, u32> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    let mut filled = 0usize;
    let deadline = Instant::now() + timeout;
    while filled < FRAME_HEADER_LEN {
        if filled == 0 && shutdown_check() {
            return Ok(FrameRead::ShutdownTick);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(FrameRead::Eof);
        }
        let slice = if filled == 0 {
            rem.min(Duration::from_millis(250))
        } else {
            rem
        };
        match rt::timeout(slice, reader.read(&mut hdr[filled..])).await {
            Ok(Ok(0)) => {
                if filled == 0 {
                    return Ok(FrameRead::Eof);
                }
                return Err(ERR_PROTOCOL_ERROR);
            }
            Ok(Ok(n)) => filled += n,
            Ok(Err(_)) => return Ok(FrameRead::Eof),
            Err(_) => {
                if filled == 0 {
                    if shutdown_check() {
                        return Ok(FrameRead::ShutdownTick);
                    }
                    continue;
                }
                return Ok(FrameRead::Eof);
            }
        }
    }

    let length = ((hdr[0] as u32) << 16) | ((hdr[1] as u32) << 8) | (hdr[2] as u32);
    if length > max_frame_size {
        return Err(ERR_FRAME_SIZE_ERROR);
    }
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;

    let mut payload = vec![0u8; length as usize];
    if length > 0 {
        match rt::timeout(timeout, reader.read_exact(&mut payload)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return Ok(FrameRead::Eof),
        }
    }

    Ok(FrameRead::Frame(H2Frame {
        frame_type,
        flags,
        stream_id,
        payload,
    }))
}

/// Race-free shared flow-control and stream lifecycle state.
struct FlowState {
    conn_window: i64,
    peer_initial_stream_window: i64,
    peer_max_frame_size: usize,
    stream_windows: HashMap<u32, i64>,
    active_streams: HashSet<u32>,
    cancelled: HashSet<u32>,
    closed: bool,
    next_waiter_id: u64,
    waiters: Vec<(u64, Waker)>,
}

struct FlowControl {
    state: Mutex<FlowState>,
}

impl FlowControl {
    fn new() -> Self {
        Self {
            state: Mutex::new(FlowState {
                conn_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
                peer_initial_stream_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
                peer_max_frame_size: SERVER_MAX_FRAME_SIZE as usize,
                stream_windows: HashMap::new(),
                active_streams: HashSet::new(),
                cancelled: HashSet::new(),
                closed: false,
                next_waiter_id: 1,
                waiters: Vec::new(),
            }),
        }
    }

    fn wake_all(waiters: Vec<(u64, Waker)>) {
        for (_, w) in waiters {
            w.wake();
        }
    }

    fn try_register_stream(&self, stream_id: u32) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.closed || st.active_streams.len() >= SERVER_MAX_CONCURRENT_STREAMS {
            return false;
        }
        st.active_streams.insert(stream_id);
        let init_win = st.peer_initial_stream_window;
        st.stream_windows.insert(stream_id, init_win);
        true
    }

    fn finish_stream(&self, stream_id: u32) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.active_streams.remove(&stream_id);
        st.stream_windows.remove(&stream_id);
        st.cancelled.remove(&stream_id);
    }

    fn active_stream_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .active_streams
            .len()
    }

    fn cancel_stream(&self, stream_id: u32) {
        let waiters = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.cancelled.insert(stream_id);
            st.stream_windows.remove(&stream_id);
            st.waiters.drain(..).collect()
        };
        Self::wake_all(waiters);
    }

    fn is_cancelled_or_closed(&self, stream_id: u32) -> bool {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.closed || st.cancelled.contains(&stream_id)
    }

    fn mark_closed(&self) {
        let waiters = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.closed = true;
            st.waiters.drain(..).collect()
        };
        Self::wake_all(waiters);
    }

    fn update_conn_window(&self, inc: u32) -> Result<(), u32> {
        let waiters = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let next = st.conn_window + inc as i64;
            if next > MAX_ALLOWED_WINDOW {
                return Err(ERR_FLOW_CONTROL_ERROR);
            }
            st.conn_window = next;
            st.waiters.drain(..).collect()
        };
        Self::wake_all(waiters);
        Ok(())
    }

    fn update_stream_window(&self, stream_id: u32, inc: u32) -> Result<(), u32> {
        let waiters = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(win) = st.stream_windows.get_mut(&stream_id) {
                let next = *win + inc as i64;
                if next > MAX_ALLOWED_WINDOW {
                    return Err(ERR_FLOW_CONTROL_ERROR);
                }
                *win = next;
            }
            st.waiters.drain(..).collect()
        };
        Self::wake_all(waiters);
        Ok(())
    }

    fn update_initial_window_size(&self, new_size: u32) -> Result<(), u32> {
        if new_size > MAX_ALLOWED_WINDOW as u32 {
            return Err(ERR_FLOW_CONTROL_ERROR);
        }
        let waiters = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let delta = new_size as i64 - st.peer_initial_stream_window;
            st.peer_initial_stream_window = new_size as i64;
            for win in st.stream_windows.values_mut() {
                let next = *win + delta;
                if next > MAX_ALLOWED_WINDOW {
                    return Err(ERR_FLOW_CONTROL_ERROR);
                }
                *win = next;
            }
            st.waiters.drain(..).collect()
        };
        Self::wake_all(waiters);
        Ok(())
    }

    fn update_peer_max_frame_size(&self, new_size: u32) -> Result<(), u32> {
        if !(SERVER_MAX_FRAME_SIZE..=MAX_FRAME_SIZE_LIMIT).contains(&new_size) {
            return Err(ERR_PROTOCOL_ERROR);
        }
        let waiters = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.peer_max_frame_size = new_size as usize;
            st.waiters.drain(..).collect()
        };
        Self::wake_all(waiters);
        Ok(())
    }

    fn peer_max_frame_size(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .peer_max_frame_size
    }

    /// Acquires up to `max_wanted` bytes of flow-control send budget for `stream_id`.
    /// Returns `None` if the stream was reset (`RST_STREAM`) or the connection closed.
    async fn acquire_send_budget(&self, stream_id: u32, max_wanted: usize) -> Option<usize> {
        struct BudgetFuture<'a> {
            flow: &'a FlowControl,
            stream_id: u32,
            max_wanted: usize,
            waiter_id: Option<u64>,
        }

        impl Future for BudgetFuture<'_> {
            type Output = Option<usize>;

            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let mut st = self.flow.state.lock().unwrap_or_else(|p| p.into_inner());
                if st.closed || st.cancelled.contains(&self.stream_id) {
                    if let Some(id) = self.waiter_id.take() {
                        st.waiters.retain(|(wid, _)| *wid != id);
                    }
                    return Poll::Ready(None);
                }
                let Some(&stream_win) = st.stream_windows.get(&self.stream_id) else {
                    if let Some(id) = self.waiter_id.take() {
                        st.waiters.retain(|(wid, _)| *wid != id);
                    }
                    return Poll::Ready(None);
                };
                let avail = st.conn_window.min(stream_win);
                if avail > 0 && self.max_wanted > 0 {
                    let take = (avail as usize)
                        .min(self.max_wanted)
                        .min(st.peer_max_frame_size);
                    st.conn_window -= take as i64;
                    if let Some(sw) = st.stream_windows.get_mut(&self.stream_id) {
                        *sw -= take as i64;
                    }
                    if let Some(id) = self.waiter_id.take() {
                        st.waiters.retain(|(wid, _)| *wid != id);
                    }
                    return Poll::Ready(Some(take));
                }
                if let Some(id) = self.waiter_id {
                    if let Some((_, slot)) = st.waiters.iter_mut().find(|(wid, _)| *wid == id) {
                        *slot = cx.waker().clone();
                    } else {
                        let new_id = st.next_waiter_id;
                        st.next_waiter_id = st.next_waiter_id.wrapping_add(1);
                        st.waiters.push((new_id, cx.waker().clone()));
                        self.waiter_id = Some(new_id);
                    }
                } else {
                    let new_id = st.next_waiter_id;
                    st.next_waiter_id = st.next_waiter_id.wrapping_add(1);
                    st.waiters.push((new_id, cx.waker().clone()));
                    self.waiter_id = Some(new_id);
                }
                Poll::Pending
            }
        }

        impl Drop for BudgetFuture<'_> {
            fn drop(&mut self) {
                if let Some(id) = self.waiter_id.take() {
                    let mut st = self.flow.state.lock().unwrap_or_else(|p| p.into_inner());
                    st.waiters.retain(|(wid, _)| *wid != id);
                }
            }
        }

        BudgetFuture {
            flow: self,
            stream_id,
            max_wanted,
            waiter_id: None,
        }
        .await
    }
}

struct ActiveStreamGuard {
    flow: Arc<FlowControl>,
    stream_id: u32,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.flow.finish_stream(self.stream_id);
    }
}

/// Validates and strips padding + optional priority fields from a `HEADERS` frame payload.
fn strip_headers_payload(frame: &H2Frame) -> Result<&[u8], u32> {
    let mut slice = frame.payload.as_slice();
    let mut pad_len = 0usize;
    if (frame.flags & FLAG_PADDED) != 0 {
        if slice.is_empty() {
            return Err(ERR_PROTOCOL_ERROR);
        }
        pad_len = slice[0] as usize;
        slice = &slice[1..];
    }
    if (frame.flags & FLAG_PRIORITY) != 0 {
        if slice.len() < 5 {
            return Err(ERR_PROTOCOL_ERROR);
        }
        slice = &slice[5..];
    }
    if pad_len > slice.len() {
        return Err(ERR_PROTOCOL_ERROR);
    }
    Ok(&slice[..slice.len() - pad_len])
}

/// Validates and strips padding from a `DATA` frame payload.
fn strip_data_payload(frame: &H2Frame) -> Result<&[u8], u32> {
    let mut slice = frame.payload.as_slice();
    if (frame.flags & FLAG_PADDED) != 0 {
        if slice.is_empty() {
            return Err(ERR_PROTOCOL_ERROR);
        }
        let pad_len = slice[0] as usize;
        slice = &slice[1..];
        if pad_len > slice.len() {
            return Err(ERR_PROTOCOL_ERROR);
        }
        slice = &slice[..slice.len() - pad_len];
    }
    Ok(slice)
}

fn is_h2_forbidden_header(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    )
}

/// Converts decoded HPACK request headers into an `IncomingRequest`, enforcing RFC 9113 §8.2.
fn build_incoming_request(decoded: Vec<(String, String)>) -> Result<IncomingRequest, &'static str> {
    let mut method: Option<String> = None;
    let mut scheme: Option<String> = None;
    let mut path: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut seen_regular = false;
    let mut headers: Vec<(String, String)> = Vec::with_capacity(decoded.len());
    let mut cookies: Vec<String> = Vec::new();
    let mut host_header: Option<String> = None;

    for (name, value) in decoded {
        if name.is_empty() {
            return Err("empty header name");
        }
        if name.starts_with(':') {
            if seen_regular {
                return Err("pseudo-header after regular header");
            }
            match name.as_str() {
                ":method" => {
                    if method.replace(value).is_some() {
                        return Err("duplicate :method");
                    }
                }
                ":scheme" => {
                    if scheme.replace(value).is_some() {
                        return Err("duplicate :scheme");
                    }
                }
                ":path" => {
                    if path.replace(value).is_some() {
                        return Err("duplicate :path");
                    }
                }
                ":authority" => {
                    if authority.replace(value).is_some() {
                        return Err("duplicate :authority");
                    }
                }
                _ => return Err("unknown or invalid request pseudo-header"),
            }
            continue;
        }

        seen_regular = true;
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err("uppercase header name");
        }
        if is_h2_forbidden_header(&name) {
            return Err("connection-specific header forbidden in HTTP/2");
        }
        if name == "te" && !value.eq_ignore_ascii_case("trailers") {
            return Err("invalid TE header value in HTTP/2");
        }
        if name == "cookie" {
            cookies.push(value);
            continue;
        }
        if name == "host" {
            host_header = Some(value.clone());
        }
        headers.push((name, value));
    }

    let method = method.ok_or("missing :method")?;
    let target = if method.eq_ignore_ascii_case("CONNECT") {
        path.unwrap_or_else(|| authority.clone().unwrap_or_default())
    } else {
        let _scheme = scheme.ok_or("missing :scheme")?;
        let p = path.ok_or("missing :path")?;
        if p.is_empty() {
            return Err("empty :path");
        }
        p
    };

    if !cookies.is_empty() {
        headers.push(("cookie".to_string(), cookies.join("; ")));
    }

    let host = authority
        .or(host_header)
        .unwrap_or_default();

    Ok(IncomingRequest {
        method,
        target,
        host,
        headers,
        body: Vec::new(),
    })
}

fn filter_h2_response_headers(headers: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if is_h2_forbidden_header(&lower) {
            continue;
        }
        out.push((lower, v));
    }
    out
}

/// Messages sent to the single HTTP/2 writer task so HPACK dynamic table updates
/// stay strictly ordered on the wire with zero mutex contention.
enum OutboundH2 {
    Frame(H2Frame),
    ResponseHeaders {
        stream_id: u32,
        status: u16,
        headers: Vec<(String, String)>,
        end_stream: bool,
    },
    SetEncoderTableSize(usize),
}

enum H2BodyChunk {
    Data(Vec<u8>),
    End,
}

async fn send_frame(tx: &mpsc::Sender<OutboundH2>, frame: H2Frame) -> bool {
    tx.send(OutboundH2::Frame(frame)).await.is_ok()
}

async fn send_response_headers(
    tx: &mpsc::Sender<OutboundH2>,
    stream_id: u32,
    status: u16,
    headers: Vec<(String, String)>,
    end_stream: bool,
) -> bool {
    tx.send(OutboundH2::ResponseHeaders {
        stream_id,
        status,
        headers,
        end_stream,
    })
    .await
    .is_ok()
}

async fn send_data_slice(
    stream_id: u32,
    bytes: &[u8],
    final_end_stream: bool,
    flow: &FlowControl,
    tx: &mpsc::Sender<OutboundH2>,
) -> bool {
    if bytes.is_empty() {
        if final_end_stream {
            return send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
        }
        return true;
    }

    let mut offset = 0usize;
    while offset < bytes.len() {
        let want = bytes.len() - offset;
        let Some(budget) = flow.acquire_send_budget(stream_id, want).await else {
            return false;
        };
        let end = offset + budget;
        let is_last = end >= bytes.len() && final_end_stream;
        let chunk = bytes[offset..end].to_vec();
        if !send_frame(tx, H2Frame::data(stream_id, chunk, is_last)).await {
            return false;
        }
        offset = end;
    }
    true
}

async fn stream_file_to_h2(
    stream_id: u32,
    file: File,
    offset: u64,
    length: u64,
    flow: &FlowControl,
    tx: &mpsc::Sender<OutboundH2>,
) {
    let mut file = match rt::spawn_blocking(move || {
        let mut f = file;
        f.seek(SeekFrom::Start(offset)).map(|_| f)
    })
    .await
    {
        Ok(Ok(f)) => f,
        _ => {
            let _ = send_frame(tx, H2Frame::rst_stream(stream_id, ERR_INTERNAL_ERROR)).await;
            return;
        }
    };

    if length == 0 {
        let _ = send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
        return;
    }

    let mut remaining = length;
    let mut buf = vec![0u8; SERVER_MAX_FRAME_SIZE as usize];
    while remaining > 0 {
        let max_frame = flow.peer_max_frame_size().max(1);
        let want = (remaining as usize).min(max_frame);
        let Some(budget) = flow.acquire_send_budget(stream_id, want).await else {
            return;
        };
        if buf.len() < budget {
            buf.resize(budget, 0);
        }
        let (f_back, b_back, res) = match rt::spawn_blocking(move || {
            let r = file.read(&mut buf[..budget]);
            (file, buf, r)
        })
        .await
        {
            Ok(tup) => tup,
            Err(_) => {
                let _ = send_frame(tx, H2Frame::rst_stream(stream_id, ERR_INTERNAL_ERROR)).await;
                return;
            }
        };
        file = f_back;
        buf = b_back;
        let n = match res {
            Ok(n) => n,
            Err(_) => {
                let _ = send_frame(tx, H2Frame::rst_stream(stream_id, ERR_INTERNAL_ERROR)).await;
                return;
            }
        };
        if n == 0 {
            let _ = send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
            return;
        }
        remaining -= n as u64;
        let is_last = remaining == 0;
        if !send_frame(tx, H2Frame::data(stream_id, buf[..n].to_vec(), is_last)).await {
            return;
        }
    }
}

async fn stream_upstream_chunked_to_h2(
    stream_id: u32,
    mut upstream: ConnStream,
    initial: Vec<u8>,
    pool_return: Option<PoolReturn>,
    flow: &FlowControl,
    tx: &mpsc::Sender<OutboundH2>,
) {
    enum State {
        SizeLine,
        ChunkData(usize),
        ChunkCrlf,
        Trailers,
        Done,
    }

    let mut pending = initial;
    let mut state = State::SizeLine;
    let mut rbuf = vec![0u8; STREAM_BUF_SIZE];

    loop {
        loop {
            match state {
                State::SizeLine => {
                    let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") else {
                        break;
                    };
                    let line = String::from_utf8_lossy(&pending[..pos]).into_owned();
                    pending.drain(..pos + 2);
                    let hex = line.split(';').next().unwrap_or("").trim();
                    let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
                        let _ = send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
                        return;
                    };
                    if chunk_len == 0 {
                        state = State::Trailers;
                    } else {
                        state = State::ChunkData(chunk_len);
                    }
                }
                State::ChunkData(rem) => {
                    if pending.is_empty() {
                        break;
                    }
                    let take = rem.min(pending.len());
                    let chunk: Vec<u8> = pending.drain(..take).collect();
                    if !send_data_slice(stream_id, &chunk, false, flow, tx).await {
                        return;
                    }
                    let left = rem - take;
                    state = if left == 0 {
                        State::ChunkCrlf
                    } else {
                        State::ChunkData(left)
                    };
                }
                State::ChunkCrlf => {
                    if pending.len() < 2 {
                        break;
                    }
                    if pending.starts_with(b"\r\n") {
                        pending.drain(..2);
                    }
                    state = State::SizeLine;
                }
                State::Trailers => {
                    if pending.starts_with(b"\r\n") {
                        pending.drain(..2);
                        state = State::Done;
                        break;
                    }
                    let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") else {
                        break;
                    };
                    pending.drain(..pos + 2);
                }
                State::Done => break,
            }
        }

        if matches!(state, State::Done) {
            if pending.is_empty()
                && let Some(pr) = pool_return
            {
                pr.release(upstream);
            }
            let _ = send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
            return;
        }
        if flow.is_cancelled_or_closed(stream_id) {
            return;
        }

        match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut rbuf)).await {
            Ok(Ok(0)) => {
                let _ = send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
                return;
            }
            Ok(Ok(n)) => pending.extend_from_slice(&rbuf[..n]),
            Ok(Err(_)) | Err(_) => {
                let _ = send_frame(tx, H2Frame::rst_stream(stream_id, ERR_INTERNAL_ERROR)).await;
                return;
            }
        }
    }
}

async fn send_h2_response_body(
    stream_id: u32,
    is_head: bool,
    resp: crate::proxy::IngressResponse,
    flow: &Arc<FlowControl>,
    tx: &mpsc::Sender<OutboundH2>,
) {
    let no_body = is_head
        || resp.status == 204
        || resp.status == 304
        || (100..200).contains(&resp.status)
        || matches!(resp.body, ResponseBody::Empty);

    let h2_headers = filter_h2_response_headers(resp.headers);
    if !send_response_headers(tx, stream_id, resp.status, h2_headers, no_body).await {
        return;
    }
    if no_body {
        return;
    }

    match resp.body {
        ResponseBody::Empty => {}
        ResponseBody::Bytes(bytes) => {
            let _ = send_data_slice(stream_id, &bytes, true, flow, tx).await;
        }
        ResponseBody::Cached(bytes) => {
            let _ = send_data_slice(stream_id, &bytes, true, flow, tx).await;
        }
        ResponseBody::FileStream {
            file,
            offset,
            length,
        } => {
            stream_file_to_h2(stream_id, file, offset, length, flow, tx).await;
        }
        ResponseBody::UpstreamFixed {
            mut upstream,
            leftover,
            mut remaining,
            pool_return,
        } => {
            let excess_leftover = leftover.len() as u64 > remaining;
            if remaining == 0 {
                if !excess_leftover
                    && let Some(pr) = pool_return
                {
                    pr.release(upstream);
                }
                let _ = send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
                return;
            }
            if !leftover.is_empty() {
                let take = (remaining as usize).min(leftover.len());
                remaining -= take as u64;
                let end = remaining == 0;
                if end && !excess_leftover
                    && let Some(pr) = pool_return
                {
                    pr.release(upstream);
                    let _ = send_data_slice(stream_id, &leftover[..take], true, flow, tx).await;
                    return;
                }
                if !send_data_slice(stream_id, &leftover[..take], end, flow, tx).await {
                    return;
                }
            }
            let mut buf = vec![0u8; STREAM_BUF_SIZE];
            while remaining > 0 {
                if flow.is_cancelled_or_closed(stream_id) {
                    return;
                }
                let to_read = (remaining as usize).min(buf.len());
                match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut buf[..to_read])).await {
                    Ok(Ok(0)) => {
                        let _ = send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
                        return;
                    }
                    Ok(Ok(n)) => {
                        remaining -= n as u64;
                        let end = remaining == 0;
                        if end && !excess_leftover
                            && let Some(pr) = pool_return
                        {
                            pr.release(upstream);
                            let _ = send_data_slice(stream_id, &buf[..n], true, flow, tx).await;
                            return;
                        }
                        if !send_data_slice(stream_id, &buf[..n], end, flow, tx).await {
                            return;
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        let _ =
                            send_frame(tx, H2Frame::rst_stream(stream_id, ERR_INTERNAL_ERROR))
                                .await;
                        return;
                    }
                }
            }
        }
        ResponseBody::UpstreamChunked {
            upstream,
            leftover,
            pool_return,
        } => {
            stream_upstream_chunked_to_h2(stream_id, upstream, leftover, pool_return, flow, tx)
                .await;
        }
        ResponseBody::UpstreamCloseDelimited {
            mut upstream,
            leftover,
        } => {
            if !leftover.is_empty()
                && !send_data_slice(stream_id, &leftover, false, flow, tx).await
            {
                return;
            }
            let mut buf = vec![0u8; STREAM_BUF_SIZE];
            loop {
                if flow.is_cancelled_or_closed(stream_id) {
                    return;
                }
                match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut buf)).await {
                    Ok(Ok(0)) => {
                        let _ = send_frame(tx, H2Frame::data(stream_id, Vec::new(), true)).await;
                        return;
                    }
                    Ok(Ok(n)) => {
                        if !send_data_slice(stream_id, &buf[..n], false, flow, tx).await {
                            return;
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        let _ =
                            send_frame(tx, H2Frame::rst_stream(stream_id, ERR_INTERNAL_ERROR))
                                .await;
                        return;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stream_request(
    stream_id: u32,
    req: IncomingRequest,
    peer_ip: String,
    is_https: bool,
    coordinator: Arc<IngressCoordinator>,
    challenge_store: Http01ChallengeStore,
    proxy_cfg: ProxyConfig,
    flow: Arc<FlowControl>,
    tx: mpsc::Sender<OutboundH2>,
    _guard: ActiveStreamGuard,
) {
    if flow.is_cancelled_or_closed(stream_id) {
        return;
    }

    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let cancel_check = || flow.is_cancelled_or_closed(stream_id);
    let outcome = process_request(
        req,
        &peer_ip,
        is_https,
        &coordinator,
        &challenge_store,
        &proxy_cfg,
        false, // WebSocket HTTP/1.1 Upgrade disabled over HTTP/2
        Some(&cancel_check),
    )
    .await;

    if flow.is_cancelled_or_closed(stream_id) {
        return;
    }

    let resp = match outcome {
        ProcessOutcome::Response(r) => r,
        ProcessOutcome::WebSocketUpgrade { .. } => {
            let _ = send_response_headers(&tx, stream_id, 501, Vec::new(), true).await;
            return;
        }
    };

    send_h2_response_body(stream_id, is_head, resp, &flow, &tx).await;
}

/// Streams a large HTTP/2 upload (>256 KiB) directly to the upstream while withholding
/// per-stream `WINDOW_UPDATE` frames until a service is up and actively draining chunks.
#[allow(clippy::too_many_arguments)]
async fn run_streaming_h2_request(
    stream_id: u32,
    req: IncomingRequest,
    declared_cl: Option<usize>,
    initial_body: Vec<u8>,
    mut body_rx: mpsc::Receiver<H2BodyChunk>,
    peer_ip: String,
    is_https: bool,
    coordinator: Arc<IngressCoordinator>,
    proxy_cfg: ProxyConfig,
    flow: Arc<FlowControl>,
    tx: mpsc::Sender<OutboundH2>,
    _guard: ActiveStreamGuard,
) {
    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let cancel_check = || flow.is_cancelled_or_closed(stream_id);

    // Hold BEFORE consuming body chunks or sending stream WINDOW_UPDATE!
    let mut acq = match acquire_upstream_for_streaming(
        &req.method,
        &req.target,
        &req.host,
        &req.headers,
        declared_cl,
        &peer_ip,
        is_https,
        &coordinator,
        &proxy_cfg,
        Some(&cancel_check),
    )
    .await
    {
        Ok(a) => a,
        Err(err_resp) => {
            if !flow.is_cancelled_or_closed(stream_id) {
                send_h2_response_body(stream_id, is_head, err_resp, &flow, &tx).await;
            }
            return;
        }
    };

    let use_chunked = declared_cl.is_none();
    let up_head = build_upstream_request_head(
        &req.method,
        &req.target,
        &req.host,
        &req.headers,
        &peer_ip,
        is_https,
        &acq,
        use_chunked,
        declared_cl,
    );
    if rt::timeout(UPSTREAM_TIMEOUT, acq.upstream.write_all(&up_head))
        .await
        .is_err_and(|_| true)
    {
        let _ = send_response_headers(&tx, stream_id, 502, Vec::new(), true).await;
        return;
    }

    let max_bytes = acq.max_body_bytes.unwrap_or(DEFAULT_MAX_BODY_BYTES);
    let mut sent_total: usize = 0;

    async fn write_chunk(up: &mut ConnStream, chunk: &[u8], chunked: bool) -> Result<(), ()> {
        if chunk.is_empty() {
            return Ok(());
        }
        if chunked {
            let hdr = format!("{:x}\r\n", chunk.len());
            rt::timeout(UPSTREAM_TIMEOUT, up.write_all(hdr.as_bytes()))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            rt::timeout(UPSTREAM_TIMEOUT, up.write_all(chunk))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            rt::timeout(UPSTREAM_TIMEOUT, up.write_all(b"\r\n"))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())
        } else {
            rt::timeout(UPSTREAM_TIMEOUT, up.write_all(chunk))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())
        }
    }

    if !initial_body.is_empty() {
        sent_total = sent_total.saturating_add(initial_body.len());
        if sent_total > max_bytes {
            let _ = send_response_headers(&tx, stream_id, 413, Vec::new(), true).await;
            return;
        }
        if write_chunk(&mut acq.upstream, &initial_body, use_chunked)
            .await
            .is_err()
        {
            let _ = send_response_headers(&tx, stream_id, 502, Vec::new(), true).await;
            return;
        }
        // Release the HTTP/2 stream + connection receive window for the drained initial buffer.
        let _ = send_frame(&tx, H2Frame::window_update(stream_id, initial_body.len() as u32)).await;
        let _ = send_frame(&tx, H2Frame::window_update(0, initial_body.len() as u32)).await;
    }

    while let Some(item) = body_rx.recv().await {
        if flow.is_cancelled_or_closed(stream_id) {
            return;
        }
        match item {
            H2BodyChunk::Data(chunk) => {
                sent_total = sent_total.saturating_add(chunk.len());
                if sent_total > max_bytes {
                    let _ = send_response_headers(&tx, stream_id, 413, Vec::new(), true).await;
                    let _ = send_frame(&tx, H2Frame::rst_stream(stream_id, ERR_CANCEL)).await;
                    return;
                }
                if write_chunk(&mut acq.upstream, &chunk, use_chunked)
                    .await
                    .is_err()
                {
                    let _ = send_response_headers(&tx, stream_id, 502, Vec::new(), true).await;
                    return;
                }
                let len_u32 = chunk.len() as u32;
                if len_u32 > 0 {
                    let _ = send_frame(&tx, H2Frame::window_update(stream_id, len_u32)).await;
                    let _ = send_frame(&tx, H2Frame::window_update(0, len_u32)).await;
                }
            }
            H2BodyChunk::End => break,
        }
    }

    if use_chunked {
        let _ = rt::timeout(UPSTREAM_TIMEOUT, acq.upstream.write_all(b"0\r\n\r\n")).await;
    }
    let _ = acq.upstream.flush().await;

    let resp = read_and_build_upstream_response(&req.method, &req.headers, acq, &coordinator).await;
    if !flow.is_cancelled_or_closed(stream_id) {
        send_h2_response_body(stream_id, is_head, resp, &flow, &tx).await;
    }
}

struct PendingStream {
    req: IncomingRequest,
    guard: ActiveStreamGuard,
}

async fn writer_loop(
    mut writer: ConnWrite,
    mut rx: mpsc::Receiver<OutboundH2>,
    flow: Arc<FlowControl>,
) {
    let mut hpack_enc = HpackEncoder::new_stateful(DEFAULT_HEADER_TABLE_SIZE);
    let mut batch = Vec::with_capacity(WRITE_BATCH_TARGET);
    let encode_msg = |msg: OutboundH2, enc: &mut HpackEncoder, out: &mut Vec<u8>| match msg {
        OutboundH2::Frame(frame) => frame.encode_into(out),
        OutboundH2::ResponseHeaders {
            stream_id,
            status,
            headers,
            end_stream,
        } => {
            let block = enc.encode_response_stateful(status, &headers);
            H2Frame::headers(stream_id, block, end_stream).encode_into(out);
        }
        OutboundH2::SetEncoderTableSize(sz) => {
            enc.set_max_table_size(sz);
        }
    };
    while let Some(msg) = rx.recv().await {
        batch.clear();
        encode_msg(msg, &mut hpack_enc, &mut batch);
        while batch.len() < WRITE_BATCH_TARGET {
            let Some(next) = rx.try_recv() else {
                break;
            };
            encode_msg(next, &mut hpack_enc, &mut batch);
        }
        if writer.write_all(&batch).await.is_err() || writer.flush().await.is_err() {
            flow.mark_closed();
            return;
        }
    }
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
}

/// Handles a single RFC 9113 HTTP/2 connection (TLS 1.3 ALPN `h2` or plain TCP in tests).
pub async fn handle_h2_connection(
    client: ConnStream,
    peer_ip: String,
    is_https: bool,
    coordinator: Arc<IngressCoordinator>,
    challenge_store: Http01ChallengeStore,
    proxy_cfg: ProxyConfig,
) {
    let (mut reader, writer) = match client.into_split() {
        Ok(pair) => pair,
        Err(_) => return,
    };

    // 1. Verify exact 24-byte HTTP/2 client connection preface.
    let mut preface = [0u8; CLIENT_PREFACE.len()];
    match rt::timeout(PREFACE_TIMEOUT, reader.read_exact(&mut preface)).await {
        Ok(Ok(())) if preface == CLIENT_PREFACE => {}
        _ => return,
    }

    let flow = Arc::new(FlowControl::new());
    let (tx, rx) = mpsc::channel::<OutboundH2>(OUTBOUND_QUEUE_CAPACITY);
    let writer_task = rt::spawn(writer_loop(writer, rx, Arc::clone(&flow)));

    // 2. Advertise server SETTINGS immediately and expand connection receive window to 2 MiB
    //    so a paused large upload stream (256 KiB per-stream window) never starves sibling GETs.
    let server_settings = H2Frame::settings(&[
        (SETTINGS_HEADER_TABLE_SIZE, DEFAULT_HEADER_TABLE_SIZE as u32),
        (SETTINGS_MAX_CONCURRENT_STREAMS, SERVER_MAX_CONCURRENT_STREAMS as u32),
        (SETTINGS_INITIAL_WINDOW_SIZE, SERVER_INITIAL_WINDOW_SIZE),
        (SETTINGS_MAX_FRAME_SIZE, SERVER_MAX_FRAME_SIZE),
    ]);
    if !send_frame(&tx, server_settings).await {
        flow.mark_closed();
        drop(tx);
        let _ = rt::timeout(Duration::from_secs(2), writer_task).await;
        return;
    }
    let initial_conn_inc =
        SERVER_CONN_INITIAL_WINDOW_SIZE.saturating_sub(DEFAULT_INITIAL_WINDOW_SIZE);
    if initial_conn_inc > 0
        && !send_frame(&tx, H2Frame::window_update(0, initial_conn_inc)).await
    {
        flow.mark_closed();
        drop(tx);
        let _ = rt::timeout(Duration::from_secs(2), writer_task).await;
        return;
    }

    let mut decoder = HpackDecoder::new(DEFAULT_HEADER_TABLE_SIZE);
    let mut open_streams: HashMap<u32, PendingStream> = HashMap::new();
    let mut streaming_streams: HashMap<u32, mpsc::Sender<H2BodyChunk>> = HashMap::new();
    let mut expecting_continuation: Option<(u32, bool, Vec<u8>)> = None;
    let mut last_stream_id: u32 = 0;
    let mut goaway_err: Option<u32> = None;
    let mut draining_sent_goaway = false;
    let mut drain_deadline: Option<Instant> = None;

    // 3. Main frame reader loop.
    loop {
        if coordinator.is_shutting_down() {
            if !draining_sent_goaway {
                let _ = send_frame(&tx, H2Frame::goaway(last_stream_id, ERR_NO_ERROR)).await;
                draining_sent_goaway = true;
                drain_deadline = Some(Instant::now() + Duration::from_secs(5));
            }
            if (flow.active_stream_count() == 0 && open_streams.is_empty())
                || drain_deadline.is_some_and(|dl| Instant::now() >= dl)
            {
                break;
            }
        }

        let shutdown_chk = || coordinator.is_shutting_down();
        let read_timeout = if let Some(dl) = drain_deadline {
            dl.saturating_duration_since(Instant::now()).max(Duration::from_millis(50))
        } else {
            IDLE_TIMEOUT
        };
        let frame = match read_frame(&mut reader, SERVER_MAX_FRAME_SIZE, read_timeout, &shutdown_chk)
            .await
        {
            Ok(FrameRead::Frame(f)) => f,
            Ok(FrameRead::Eof) => break,
            Ok(FrameRead::ShutdownTick) => {
                if !draining_sent_goaway {
                    let _ = send_frame(&tx, H2Frame::goaway(last_stream_id, ERR_NO_ERROR)).await;
                    draining_sent_goaway = true;
                    drain_deadline = Some(Instant::now() + Duration::from_secs(5));
                }
                if (flow.active_stream_count() == 0 && open_streams.is_empty())
                    || drain_deadline.is_some_and(|dl| Instant::now() >= dl)
                {
                    break;
                }
                rt::sleep(Duration::from_millis(20)).await;
                continue;
            }
            Err(code) => {
                goaway_err = Some(code);
                break;
            }
        };

        // RFC 9113 §6.10: CONTINUATION must strictly follow HEADERS without END_HEADERS.
        if let Some((cont_sid, _end_stream, ref mut block)) = expecting_continuation {
            if frame.frame_type != FRAME_CONTINUATION || frame.stream_id != cont_sid {
                goaway_err = Some(ERR_PROTOCOL_ERROR);
                break;
            }
            if block.len().saturating_add(frame.payload.len()) > MAX_HEADER_BYTES {
                goaway_err = Some(ERR_PROTOCOL_ERROR);
                break;
            }
            block.extend_from_slice(&frame.payload);
            if (frame.flags & FLAG_END_HEADERS) != 0 {
                let (sid, es, full_block) = expecting_continuation.take().unwrap();
                if let Err(code) = dispatch_headers_block(
                    sid,
                    es,
                    &full_block,
                    &mut decoder,
                    &mut open_streams,
                    &flow,
                    &tx,
                    &peer_ip,
                    is_https,
                    &coordinator,
                    &challenge_store,
                    &proxy_cfg,
                )
                .await
                {
                    goaway_err = Some(code);
                    break;
                }
            }
            continue;
        }

        match frame.frame_type {
            FRAME_SETTINGS => {
                if frame.stream_id != 0 {
                    goaway_err = Some(ERR_PROTOCOL_ERROR);
                    break;
                }
                if (frame.flags & FLAG_ACK) != 0 {
                    if !frame.payload.is_empty() {
                        goaway_err = Some(ERR_FRAME_SIZE_ERROR);
                        break;
                    }
                    continue;
                }
                if frame.payload.len() % 6 != 0 {
                    goaway_err = Some(ERR_FRAME_SIZE_ERROR);
                    break;
                }
                let mut settings_err = None;
                for chunk in frame.payload.chunks_exact(6) {
                    let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                    match id {
                        SETTINGS_HEADER_TABLE_SIZE => {
                            let _ = tx.send(OutboundH2::SetEncoderTableSize(val as usize)).await;
                        }
                        SETTINGS_ENABLE_PUSH => {
                            if val > 1 {
                                settings_err = Some(ERR_PROTOCOL_ERROR);
                                break;
                            }
                        }
                        SETTINGS_INITIAL_WINDOW_SIZE => {
                            if let Err(code) = flow.update_initial_window_size(val) {
                                settings_err = Some(code);
                                break;
                            }
                        }
                        SETTINGS_MAX_FRAME_SIZE => {
                            if let Err(code) = flow.update_peer_max_frame_size(val) {
                                settings_err = Some(code);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(code) = settings_err {
                    goaway_err = Some(code);
                    break;
                }
                if !send_frame(&tx, H2Frame::settings_ack()).await {
                    break;
                }
            }

            FRAME_PING => {
                if frame.stream_id != 0 {
                    goaway_err = Some(ERR_PROTOCOL_ERROR);
                    break;
                }
                if frame.payload.len() != 8 {
                    goaway_err = Some(ERR_FRAME_SIZE_ERROR);
                    break;
                }
                if (frame.flags & FLAG_ACK) == 0 {
                    let mut opaque = [0u8; 8];
                    opaque.copy_from_slice(&frame.payload);
                    if !send_frame(&tx, H2Frame::ping_ack(opaque)).await {
                        break;
                    }
                }
            }

            FRAME_WINDOW_UPDATE => {
                if frame.payload.len() != 4 {
                    goaway_err = Some(ERR_FRAME_SIZE_ERROR);
                    break;
                }
                let inc = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]) & 0x7fff_ffff;
                if inc == 0 {
                    if frame.stream_id == 0 {
                        goaway_err = Some(ERR_PROTOCOL_ERROR);
                        break;
                    }
                    let _ = send_frame(&tx, H2Frame::rst_stream(frame.stream_id, ERR_PROTOCOL_ERROR)).await;
                    continue;
                }
                let res = if frame.stream_id == 0 {
                    flow.update_conn_window(inc)
                } else {
                    flow.update_stream_window(frame.stream_id, inc)
                };
                if let Err(code) = res {
                    if frame.stream_id == 0 {
                        goaway_err = Some(code);
                        break;
                    }
                    let _ = send_frame(&tx, H2Frame::rst_stream(frame.stream_id, code)).await;
                }
            }

            FRAME_RST_STREAM => {
                if frame.stream_id == 0 {
                    goaway_err = Some(ERR_PROTOCOL_ERROR);
                    break;
                }
                if frame.payload.len() != 4 {
                    goaway_err = Some(ERR_FRAME_SIZE_ERROR);
                    break;
                }
                open_streams.remove(&frame.stream_id);
                streaming_streams.remove(&frame.stream_id);
                flow.cancel_stream(frame.stream_id);
            }

            FRAME_GOAWAY => {
                if frame.stream_id != 0 {
                    goaway_err = Some(ERR_PROTOCOL_ERROR);
                    break;
                }
                if frame.payload.len() < 8 {
                    goaway_err = Some(ERR_FRAME_SIZE_ERROR);
                    break;
                }
                // Stop accepting new streams and let in-flight responses finish draining.
                break;
            }

            FRAME_PRIORITY => {
                if frame.stream_id == 0 {
                    goaway_err = Some(ERR_PROTOCOL_ERROR);
                    break;
                }
                if frame.payload.len() != 5 {
                    goaway_err = Some(ERR_FRAME_SIZE_ERROR);
                    break;
                }
                // RFC 9113 deprecates RFC 7540 priorities; ignore payload.
            }

            FRAME_HEADERS => {
                let sid = frame.stream_id;
                if sid == 0 || sid % 2 == 0 || sid <= last_stream_id {
                    goaway_err = Some(ERR_PROTOCOL_ERROR);
                    break;
                }
                if draining_sent_goaway {
                    let _ = send_frame(&tx, H2Frame::rst_stream(sid, ERR_REFUSED_STREAM)).await;
                    continue;
                }
                last_stream_id = sid;
                let frag = match strip_headers_payload(&frame) {
                    Ok(f) => f,
                    Err(code) => {
                        goaway_err = Some(code);
                        break;
                    }
                };
                if frag.len() > MAX_HEADER_BYTES {
                    goaway_err = Some(ERR_PROTOCOL_ERROR);
                    break;
                }
                let end_stream = (frame.flags & FLAG_END_STREAM) != 0;
                if (frame.flags & FLAG_END_HEADERS) != 0 {
                    if let Err(code) = dispatch_headers_block(
                        sid,
                        end_stream,
                        frag,
                        &mut decoder,
                        &mut open_streams,
                        &flow,
                        &tx,
                        &peer_ip,
                        is_https,
                        &coordinator,
                        &challenge_store,
                        &proxy_cfg,
                    )
                    .await
                    {
                        goaway_err = Some(code);
                        break;
                    }
                } else {
                    expecting_continuation = Some((sid, end_stream, frag.to_vec()));
                }
            }

            FRAME_CONTINUATION => {
                // Unexpected CONTINUATION without preceding HEADERS.
                goaway_err = Some(ERR_PROTOCOL_ERROR);
                break;
            }

            FRAME_DATA => {
                let sid = frame.stream_id;
                if sid == 0 {
                    goaway_err = Some(ERR_PROTOCOL_ERROR);
                    break;
                }
                let data = match strip_data_payload(&frame) {
                    Ok(d) => d,
                    Err(code) => {
                        goaway_err = Some(code);
                        break;
                    }
                };
                let data_len = data.len();
                let end_stream = (frame.flags & FLAG_END_STREAM) != 0;

                if let Some(body_tx) = streaming_streams.get(&sid).cloned() {
                    if data_len > 0 && body_tx.try_send(H2BodyChunk::Data(data.to_vec())).is_err() {
                        streaming_streams.remove(&sid);
                        flow.cancel_stream(sid);
                        let _ = send_frame(&tx, H2Frame::rst_stream(sid, ERR_FLOW_CONTROL_ERROR)).await;
                        continue;
                    }
                    if end_stream {
                        let _ = body_tx.try_send(H2BodyChunk::End);
                        streaming_streams.remove(&sid);
                    }
                    // Intentionally do NOT send stream or conn WINDOW_UPDATE here:
                    // `run_streaming_h2_request` issues them ONLY after upstream accepts each chunk!
                    continue;
                }

                let Some(entry) = open_streams.get_mut(&sid) else {
                    if data_len > 0 {
                        let _ = send_frame(&tx, H2Frame::window_update(0, data_len as u32)).await;
                    }
                    let _ = send_frame(&tx, H2Frame::rst_stream(sid, ERR_STREAM_CLOSED)).await;
                    continue;
                };

                if entry.req.body.len().saturating_add(data_len) > DEFAULT_MAX_BODY_BYTES {
                    open_streams.remove(&sid);
                    flow.cancel_stream(sid);
                    if data_len > 0 {
                        let _ = send_frame(&tx, H2Frame::window_update(0, data_len as u32)).await;
                    }
                    let _ = send_frame(&tx, H2Frame::rst_stream(sid, ERR_CANCEL)).await;
                    continue;
                }

                let declared_cl = entry
                    .req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok());
                let exceeds_replay_cap = !end_stream
                    && (entry.req.body.len().saturating_add(data_len) > REQUEST_BODY_REPLAY_BUFFER_BYTES
                        || declared_cl.is_some_and(|cl| cl > REQUEST_BODY_REPLAY_BUFFER_BYTES));

                if exceeds_replay_cap {
                    let mut pending = open_streams.remove(&sid).unwrap();
                    pending.req.body.extend_from_slice(data);
                    let initial_body = std::mem::take(&mut pending.req.body);
                    let (body_tx, body_rx) = mpsc::channel::<H2BodyChunk>(32);
                    streaming_streams.insert(sid, body_tx);
                    let coord_c = Arc::clone(&coordinator);
                    let pcfg_c = clone_proxy_cfg(&proxy_cfg);
                    let flow_c = Arc::clone(&flow);
                    let tx_c = tx.clone();
                    let peer_c = peer_ip.clone();
                    rt::spawn(run_streaming_h2_request(
                        sid,
                        pending.req,
                        declared_cl,
                        initial_body,
                        body_rx,
                        peer_c,
                        is_https,
                        coord_c,
                        pcfg_c,
                        flow_c,
                        tx_c,
                        pending.guard,
                    ));
                    continue;
                }

                if data_len > 0 {
                    let _ = send_frame(&tx, H2Frame::window_update(0, data_len as u32)).await;
                }
                entry.req.body.extend_from_slice(data);

                if end_stream {
                    let pending = open_streams.remove(&sid).unwrap();
                    spawn_stream_task(
                        sid,
                        pending.req,
                        peer_ip.clone(),
                        is_https,
                        Arc::clone(&coordinator),
                        Arc::clone(&challenge_store),
                        clone_proxy_cfg(&proxy_cfg),
                        Arc::clone(&flow),
                        tx.clone(),
                        pending.guard,
                    );
                } else if data_len > 0 {
                    let _ = send_frame(&tx, H2Frame::window_update(sid, data_len as u32)).await;
                }
            }

            _ => {
                // Unknown frame types must be ignored per RFC 9113 §4.1.
            }
        }
    }

    if let Some(code) = goaway_err {
        let _ = tx.try_send(OutboundH2::Frame(H2Frame::goaway(last_stream_id, code)));
        flow.mark_closed();
    } else if !draining_sent_goaway {
        let _ = tx.try_send(OutboundH2::Frame(H2Frame::goaway(last_stream_id, ERR_NO_ERROR)));
    }

    open_streams.clear();
    streaming_streams.clear();
    drop(tx);
    // Give writer time to flush GOAWAY, in-flight responses, and TLS close_notify.
    if rt::timeout(Duration::from_secs(5), writer_task).await.is_err() {
        flow.mark_closed();
    } else {
        flow.mark_closed();
    }
}

fn clone_proxy_cfg(cfg: &ProxyConfig) -> ProxyConfig {
    cfg.clone()
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_headers_block(
    stream_id: u32,
    end_stream: bool,
    block: &[u8],
    decoder: &mut HpackDecoder,
    open_streams: &mut HashMap<u32, PendingStream>,
    flow: &Arc<FlowControl>,
    tx: &mpsc::Sender<OutboundH2>,
    peer_ip: &str,
    is_https: bool,
    coordinator: &Arc<IngressCoordinator>,
    challenge_store: &Http01ChallengeStore,
    proxy_cfg: &ProxyConfig,
) -> Result<(), u32> {
    let decoded = decoder.decode(block).map_err(|_| ERR_COMPRESSION_ERROR)?;
    if !flow.try_register_stream(stream_id) {
        let _ = send_frame(tx, H2Frame::rst_stream(stream_id, ERR_REFUSED_STREAM)).await;
        return Ok(());
    }
    let guard = ActiveStreamGuard {
        flow: Arc::clone(flow),
        stream_id,
    };

    let req = match build_incoming_request(decoded) {
        Ok(r) => r,
        Err(_) => {
            let _ = send_frame(tx, H2Frame::rst_stream(stream_id, ERR_PROTOCOL_ERROR)).await;
            return Ok(());
        }
    };

    if end_stream {
        spawn_stream_task(
            stream_id,
            req,
            peer_ip.to_string(),
            is_https,
            Arc::clone(coordinator),
            Arc::clone(challenge_store),
            clone_proxy_cfg(proxy_cfg),
            Arc::clone(flow),
            tx.clone(),
            guard,
        );
    } else {
        open_streams.insert(stream_id, PendingStream { req, guard });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_stream_task(
    stream_id: u32,
    req: IncomingRequest,
    peer_ip: String,
    is_https: bool,
    coordinator: Arc<IngressCoordinator>,
    challenge_store: Http01ChallengeStore,
    proxy_cfg: ProxyConfig,
    flow: Arc<FlowControl>,
    tx: mpsc::Sender<OutboundH2>,
    guard: ActiveStreamGuard,
) {
    rt::spawn(run_stream_request(
        stream_id,
        req,
        peer_ip,
        is_https,
        coordinator,
        challenge_store,
        proxy_cfg,
        flow,
        tx,
        guard,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_common::system::config::AetherConfig;
    use aether_common::system::ingress::IngressRoute;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use webergency_stack_core::codec::compress::brotli::brotli_decompress;
    use webergency_stack_core::codec::compress::deflate::gzip_decompress;
    use webergency_stack_core::codec::compress::zstd::zstd_decompress;
    use webergency_stack_core::net::TcpListener as AsyncTcpListener;
    use webergency_stack_core::net::TcpStream as AsyncTcpStream;
    use webergency_stack_core::net::tls::{TlsAcceptor, TlsServerConfig};
    use webergency_stack_core::security::crypto::p256::P256Keypair;
    use webergency_stack_core::security::crypto::x509::generate_self_signed_p256_cert;

    use crate::cache::HotFileCache;
    use crate::proxy::RouteTable;

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aether-ingress-h2-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn read_client_frame(sock: &mut AsyncTcpStream) -> Option<H2Frame> {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        if sock.read_exact(&mut hdr).await.is_err() {
            return None;
        }
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let frame_type = hdr[3];
        let flags = hdr[4];
        let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
        let mut payload = vec![0u8; len];
        if len > 0 && sock.read_exact(&mut payload).await.is_err() {
            return None;
        }
        Some(H2Frame {
            frame_type,
            flags,
            stream_id,
            payload,
        })
    }

    async fn write_client_frame(sock: &mut AsyncTcpStream, frame: &H2Frame) {
        let mut out = Vec::new();
        frame.encode_into(&mut out);
        sock.write_all(&out).await.unwrap();
    }

    async fn h2_client_handshake(sock: &mut AsyncTcpStream) {
        sock.write_all(CLIENT_PREFACE).await.unwrap();
        write_client_frame(sock, &H2Frame::settings(&[])).await;
        sock.flush().await.unwrap();

        // Read server SETTINGS (and optional initial conn WINDOW_UPDATE + SETTINGS ACK).
        let mut got_server_settings = false;
        let mut got_settings_ack = false;
        while !(got_server_settings && got_settings_ack) {
            let f = read_client_frame(sock).await.expect("expected server handshake frame");
            if f.frame_type == FRAME_SETTINGS {
                if (f.flags & FLAG_ACK) != 0 {
                    got_settings_ack = true;
                } else {
                    got_server_settings = true;
                    write_client_frame(sock, &H2Frame::settings_ack()).await;
                    sock.flush().await.unwrap();
                }
            }
        }
    }

    #[test]
    fn h2_rejects_malformed_preface() {
        rt::block_on(async {
            let cfg = AetherConfig::default();
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();
            let listener = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                handle_h2_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig {
                        redirect_http_to_https: false,
                        hsts_max_age: 0,
                        hot_cache: Arc::new(HotFileCache::default()),
                        ..ProxyConfig::test_with_cache(Arc::new(HotFileCache::default()))
                    },
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: bad\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            match client.read(&mut buf).await {
                Ok(0) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                other => panic!("server must close immediately on invalid H2 preface, got {:?}", other),
            }
            srv.await.unwrap();
        });
    }

    #[test]
    fn h2_multiplexes_20_concurrent_streams_and_ping_ack() {
        rt::block_on(async {
            let upstream = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = upstream.local_addr().unwrap();
            let up_task = rt::spawn(async move {
                for _ in 0..20usize {
                    let (mut sock, _) = upstream.accept().await.unwrap();
                    rt::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let n = sock.read(&mut buf).await.unwrap();
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let line = req.lines().next().unwrap_or("");
                        let path = line.split_whitespace().nth(1).unwrap_or("/");
                        // Stagger responses slightly to exercise true interleaving.
                        let idx: u64 = path.trim_start_matches("/item/").parse().unwrap_or(0);
                        rt::sleep(Duration::from_millis((20 - (idx % 20)) * 2)).await;
                        let body = format!("ok-{}", idx);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nServer: leaky\r\nConnection: keep-alive\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "mux.local".to_string(),
                upstream: Some(format!("http://{}", up_addr)),
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();
            let listener = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                handle_h2_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig::test_with_cache(Arc::new(HotFileCache::default())),
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(addr).await.unwrap();
            h2_client_handshake(&mut client).await;

            // Fire 20 concurrent streams before reading any response.
            let enc = HpackEncoder::new();
            for i in 0..20u32 {
                let sid = i * 2 + 1;
                let path = format!("/item/{}", i);
                let block = enc.encode(&[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "mux.local"),
                    (":path", &path),
                ]);
                write_client_frame(&mut client, &H2Frame::headers(sid, block, true)).await;
            }
            // Send a PING alongside the 20 streams.
            let ping_data = *b"PINGTEST";
            write_client_frame(
                &mut client,
                &H2Frame {
                    frame_type: FRAME_PING,
                    flags: 0,
                    stream_id: 0,
                    payload: ping_data.to_vec(),
                },
            )
            .await;
            client.flush().await.unwrap();

            let mut dec = HpackDecoder::new(DEFAULT_HEADER_TABLE_SIZE);
            let mut headers_map: HashMap<u32, Vec<(String, String)>> = HashMap::new();
            let mut bodies_map: HashMap<u32, Vec<u8>> = HashMap::new();
            let mut finished: HashSet<u32> = HashSet::new();
            let mut got_ping_ack = false;

            while finished.len() < 20 || !got_ping_ack {
                let f = read_client_frame(&mut client).await.expect("unexpected EOF");
                match f.frame_type {
                    FRAME_PING => {
                        assert_eq!(f.flags & FLAG_ACK, FLAG_ACK);
                        assert_eq!(f.payload, ping_data);
                        got_ping_ack = true;
                    }
                    FRAME_HEADERS => {
                        let h = dec.decode(&f.payload).unwrap();
                        headers_map.insert(f.stream_id, h);
                        if (f.flags & FLAG_END_STREAM) != 0 {
                            finished.insert(f.stream_id);
                        }
                    }
                    FRAME_DATA => {
                        bodies_map.entry(f.stream_id).or_default().extend_from_slice(&f.payload);
                        if (f.flags & FLAG_END_STREAM) != 0 {
                            finished.insert(f.stream_id);
                        }
                    }
                    FRAME_WINDOW_UPDATE => {}
                    other => panic!("unexpected frame type {}", other),
                }
            }

            for i in 0..20u32 {
                let sid = i * 2 + 1;
                let hdrs = &headers_map[&sid];
                assert!(hdrs.iter().any(|(k, v)| k == ":status" && v == "200"));
                assert!(hdrs.iter().any(|(k, _)| k == "strict-transport-security"));
                assert!(!hdrs.iter().any(|(k, _)| k == "server"));
                assert!(!hdrs.iter().any(|(k, _)| k == "connection"));
                assert!(!hdrs.iter().any(|(k, _)| k == "keep-alive"));
                assert_eq!(bodies_map[&sid], format!("ok-{}", i).as_bytes());
            }

            write_client_frame(&mut client, &H2Frame::goaway(39, ERR_NO_ERROR)).await;
            client.flush().await.unwrap();
            up_task.await.unwrap();
            srv.await.unwrap();
        });
    }

    #[test]
    fn h2_static_hot_cache_compression_range_and_flow_control_over_128kib() {
        rt::block_on(async {
            let root = temp_dir("static-flow");
            let big_payload: Vec<u8> = (0..(192 * 1024)).map(|i| ((i * 29) % 251) as u8).collect();
            fs::write(root.join("big.bin"), &big_payload).unwrap();
            let text_payload = "hello-h2-compressible-".repeat(200);
            fs::write(root.join("app.json"), text_payload.as_bytes()).unwrap();

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "static.local".to_string(),
                static_root: Some(root.to_string_lossy().into_owned()),
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();
            let listener = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                handle_h2_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig::test_with_cache(Arc::new(HotFileCache::default())),
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(addr).await.unwrap();
            h2_client_handshake(&mut client).await;
            let enc = HpackEncoder::new();

            // Stream 1: large 192 KiB file (exceeds initial 65535B window -> requires WINDOW_UPDATE!)
            let b1 = enc.encode(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "static.local"),
                (":path", "/big.bin"),
            ]);
            write_client_frame(&mut client, &H2Frame::headers(1, b1, true)).await;

            // Stream 3: compressible JSON with zstd
            let b3 = enc.encode(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "static.local"),
                (":path", "/app.json"),
                ("accept-encoding", "gzip, zstd"),
            ]);
            write_client_frame(&mut client, &H2Frame::headers(3, b3, true)).await;

            // Stream 5: Range request on big.bin (bytes=100-199)
            let b5 = enc.encode(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "static.local"),
                (":path", "/big.bin"),
                ("range", "bytes=100-199"),
            ]);
            write_client_frame(&mut client, &H2Frame::headers(5, b5, true)).await;

            // Stream 7: HEAD request (END_STREAM on HEADERS, zero DATA)
            let b7 = enc.encode(&[
                (":method", "HEAD"),
                (":scheme", "https"),
                (":authority", "static.local"),
                (":path", "/app.json"),
            ]);
            write_client_frame(&mut client, &H2Frame::headers(7, b7, true)).await;
            client.flush().await.unwrap();

            let mut dec = HpackDecoder::new(DEFAULT_HEADER_TABLE_SIZE);
            let mut hdrs: HashMap<u32, Vec<(String, String)>> = HashMap::new();
            let mut bodies: HashMap<u32, Vec<u8>> = HashMap::new();
            let mut done: HashSet<u32> = HashSet::new();
            let mut window_updates_sent = 0usize;

            while done.len() < 4 {
                let f = read_client_frame(&mut client).await.expect("unexpected EOF");
                match f.frame_type {
                    FRAME_HEADERS => {
                        let h = dec.decode(&f.payload).unwrap();
                        hdrs.insert(f.stream_id, h);
                        if (f.flags & FLAG_END_STREAM) != 0 {
                            done.insert(f.stream_id);
                        }
                    }
                    FRAME_DATA => {
                        let n = f.payload.len();
                        bodies.entry(f.stream_id).or_default().extend_from_slice(&f.payload);
                        if n > 0 {
                            // Grant peer window incrementally to verify flow-control wakeups.
                            write_client_frame(&mut client, &H2Frame::window_update(0, n as u32))
                                .await;
                            write_client_frame(
                                &mut client,
                                &H2Frame::window_update(f.stream_id, n as u32),
                            )
                            .await;
                            client.flush().await.unwrap();
                            window_updates_sent += 1;
                        }
                        if (f.flags & FLAG_END_STREAM) != 0 {
                            done.insert(f.stream_id);
                        }
                    }
                    FRAME_WINDOW_UPDATE => {}
                    other => panic!("unexpected frame {}", other),
                }
            }

            assert!(window_updates_sent > 4, "expected multiple WINDOW_UPDATE rounds");
            assert_eq!(bodies[&1], big_payload);
            assert!(hdrs[&3].iter().any(|(k, v)| k == "content-encoding" && v == "zstd"));
            assert_eq!(zstd_decompress(&bodies[&3]).unwrap(), text_payload.as_bytes());
            assert!(hdrs[&5].iter().any(|(k, v)| k == ":status" && v == "206"));
            assert_eq!(bodies[&5], &big_payload[100..200]);
            assert!(hdrs[&7].iter().any(|(k, v)| k == ":status" && v == "200"));
            assert!(!bodies.contains_key(&7));

            // Send second request for app.json with gzip (hits HotFileCache path as well)
            let b9 = enc.encode(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "static.local"),
                (":path", "/app.json"),
                ("accept-encoding", "gzip"),
            ]);
            write_client_frame(&mut client, &H2Frame::headers(9, b9, true)).await;
            client.flush().await.unwrap();

            let mut body9 = Vec::new();
            let mut hdr9 = Vec::new();
            loop {
                let f = read_client_frame(&mut client).await.unwrap();
                match f.frame_type {
                    FRAME_HEADERS => hdr9 = dec.decode(&f.payload).unwrap(),
                    FRAME_DATA => {
                        body9.extend_from_slice(&f.payload);
                        if (f.flags & FLAG_END_STREAM) != 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            assert!(hdr9.iter().any(|(k, v)| k == "content-encoding" && v == "gzip"));
            assert_eq!(gzip_decompress(&body9).unwrap(), text_payload.as_bytes());

            // Send third request for app.json with br, gzip -> selects br (Brotli)
            let b10 = enc.encode(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "static.local"),
                (":path", "/app.json"),
                ("accept-encoding", "br, gzip"),
            ]);
            write_client_frame(&mut client, &H2Frame::headers(13, b10, true)).await;
            client.flush().await.unwrap();

            let mut body13 = Vec::new();
            let mut hdr13 = Vec::new();
            loop {
                let f = read_client_frame(&mut client).await.unwrap();
                match f.frame_type {
                    FRAME_HEADERS => hdr13 = dec.decode(&f.payload).unwrap(),
                    FRAME_DATA => {
                        body13.extend_from_slice(&f.payload);
                        if (f.flags & FLAG_END_STREAM) != 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            assert!(hdr13.iter().any(|(k, v)| k == "content-encoding" && v == "br"));
            assert_eq!(brotli_decompress(&body13).unwrap(), text_payload.as_bytes());

            // Stream 11: big.bin cancelled immediately with RST_STREAM
            let b11 = enc.encode(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "static.local"),
                (":path", "/big.bin"),
            ]);
            write_client_frame(&mut client, &H2Frame::headers(15, b11, true)).await;
            write_client_frame(&mut client, &H2Frame::rst_stream(15, ERR_CANCEL)).await;
            client.flush().await.unwrap();

            // Connection stays alive after RST_STREAM — verify with PING.
            let ping_after = *b"AFTERRST";
            write_client_frame(
                &mut client,
                &H2Frame {
                    frame_type: FRAME_PING,
                    flags: 0,
                    stream_id: 0,
                    payload: ping_after.to_vec(),
                },
            )
            .await;
            client.flush().await.unwrap();
            loop {
                let f = read_client_frame(&mut client).await.unwrap();
                if f.frame_type == FRAME_PING && (f.flags & FLAG_ACK) != 0 {
                    assert_eq!(f.payload, ping_after);
                    break;
                }
            }

            write_client_frame(&mut client, &H2Frame::goaway(11, ERR_NO_ERROR)).await;
            client.flush().await.unwrap();
            srv.await.unwrap();
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn h2_live_curl_http2_tls13_interop() {
        use std::process::Command;

        let curl_ver = Command::new("curl").arg("--version").output();
        let Ok(ver_out) = curl_ver else {
            return;
        };
        let ver_text = String::from_utf8_lossy(&ver_out.stdout);
        if !ver_text.contains("HTTP2") {
            return;
        }

        let root = temp_dir("curl-h2");
        let expected_body = "hello-from-aether-http2-tls13\n";
        fs::write(root.join("index.html"), expected_body.as_bytes()).unwrap();

        let kp = P256Keypair::generate().unwrap();
        let (cert_der, _) = generate_self_signed_p256_cert("localhost", &["localhost", "127.0.0.1"], &kp);
        let tls_cfg = TlsServerConfig::new(vec![cert_der], kp)
            .with_alpn_protocols(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let acceptor = TlsAcceptor::new(tls_cfg);

        let mut cfg = AetherConfig::default();
        cfg.ingress.routes.push(IngressRoute {
            host: "127.0.0.1".to_string(),
            static_root: Some(root.to_string_lossy().into_owned()),
            ..IngressRoute::default()
        });
        let table = IngressCoordinator::for_test(RouteTable::build(
            &cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        let chall = crate::acme::new_challenge_store();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let srv_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let async_listener = AsyncTcpListener::from_std(listener).unwrap();
                let (sock, _) = rt::timeout(Duration::from_secs(10), async_listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let tls_stream = acceptor.accept(sock).await.unwrap();
                assert_eq!(tls_stream.negotiated_alpn.as_deref(), Some(&b"h2"[..]));
                handle_h2_connection(
                    ConnStream::Tls(tls_stream),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig::test_with_cache(Arc::new(HotFileCache::default())),
                )
                .await;
            });
        });

        let url = format!("https://127.0.0.1:{}/index.html", addr.port());
        let out = Command::new("curl")
            .args(["--http2", "-k", "-sS", "-i", "--max-time", "10", &url])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "curl --http2 failed: status={:?}\nstdout:\n{}\nstderr:\n{}",
            out.status,
            stdout,
            stderr
        );
        assert!(
            stdout.starts_with("HTTP/2 200"),
            "expected HTTP/2 200 response, got:\n{}",
            stdout
        );
        assert!(stdout.contains("strict-transport-security:"));
        assert!(stdout.ends_with(expected_body), "unexpected body:\n{}", stdout);

        srv_thread.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handle_h2_connection_graceful_drain_sends_goaway_and_drains() {
        let root = temp_dir("h2-drain");
        fs::write(root.join("index.html"), b"h2-drain-ok").unwrap();
        let mut cfg = AetherConfig::default();
        cfg.ingress.routes.push(IngressRoute {
            host: "h2drain.local".to_string(),
            static_root: Some(root.to_string_lossy().into_owned()),
            ..IngressRoute::default()
        });
        let coord = IngressCoordinator::for_test(RouteTable::build(
            &cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        let chall = crate::acme::new_challenge_store();
        let pcfg = ProxyConfig::test_with_cache(Arc::new(HotFileCache::default()));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let coord_srv = Arc::clone(&coord);
        let srv_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let async_listener = AsyncTcpListener::from_std(listener).unwrap();
                let (sock, _) = async_listener.accept().await.unwrap();
                let _guard = coord_srv.track_connection();
                handle_h2_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    false,
                    coord_srv,
                    chall,
                    pcfg,
                )
                .await;
            });
        });

        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        use std::io::{Read as _, Write as _};

        // Send HTTP/2 client preface + empty SETTINGS + stream 1 GET /index.html.
        let mut out = Vec::new();
        out.extend_from_slice(CLIENT_PREFACE);
        H2Frame::settings(&[]).encode_into(&mut out);
        let req_block = HpackEncoder::new().encode(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "h2drain.local"),
            (":path", "/index.html"),
        ]);
        H2Frame::headers(1, req_block, true).encode_into(&mut out);
        client.write_all(&out).unwrap();
        client.flush().unwrap();

        let read_next_frame = |s: &mut std::net::TcpStream| -> Option<H2Frame> {
            let mut hdr = [0u8; 9];
            if s.read_exact(&mut hdr).is_err() {
                return None;
            }
            let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let mut payload = vec![0u8; len];
            if len > 0 && s.read_exact(&mut payload).is_err() {
                return None;
            }
            Some(H2Frame {
                frame_type: hdr[3],
                flags: hdr[4],
                stream_id: u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff,
                payload,
            })
        };

        // Wait until stream 1 finishes with DATA(END_STREAM).
        let mut saw_end_stream = false;
        while let Some(f) = read_next_frame(&mut client) {
            if f.frame_type == FRAME_DATA && f.stream_id == 1 {
                assert_eq!(f.payload, b"h2-drain-ok");
                if (f.flags & FLAG_END_STREAM) != 0 {
                    saw_end_stream = true;
                    break;
                }
            }
        }
        assert!(saw_end_stream, "expected stream 1 DATA(END_STREAM)");

        // Trigger graceful shutdown and assert server sends GOAWAY(last_stream_id=1, ERR_NO_ERROR) and drains.
        let t0 = Instant::now();
        coord.begin_shutdown();
        let mut saw_goaway = false;
        while let Some(f) = read_next_frame(&mut client) {
            if f.frame_type == FRAME_GOAWAY {
                let last_sid = u32::from_be_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]]) & 0x7fff_ffff;
                let err_code = u32::from_be_bytes([f.payload[4], f.payload[5], f.payload[6], f.payload[7]]);
                assert_eq!(last_sid, 1);
                assert_eq!(err_code, ERR_NO_ERROR);
                saw_goaway = true;
                break;
            }
        }
        assert!(saw_goaway, "expected GOAWAY(last_stream_id=1, ERR_NO_ERROR)");
        let remaining = rt::block_on(coord.wait_for_drain(Duration::from_secs(2)));
        assert_eq!(remaining, 0);
        assert!(t0.elapsed() < Duration::from_secs(1));

        srv_thread.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}
