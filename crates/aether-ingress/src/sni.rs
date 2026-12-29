use std::io;
use std::net::Shutdown;
use std::time::{Duration, Instant};

use webergency_stack_core::net::TcpStream as AsyncTcpStream;
use webergency_stack_core::rt;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME: u8 = 0x00;
const MAX_CLIENT_HELLO_PEEK: usize = 16 * 1024;
const RELAY_BUF_SIZE: usize = 16 * 1024;

/// Result of inspecting a buffered prefix of a TCP connection for TLS ClientHello SNI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniPeekResult {
    /// A valid ASCII SNI hostname (lowercased, trailing dot stripped) was found.
    Hostname(String),
    /// Enough data was inspected to determine there is no TLS ClientHello SNI.
    Absent,
    /// More bytes are needed before a decision can be made.
    Incomplete,
}

/// Validates and normalizes an SNI hostname (ASCII LDH labels, lowercased).
fn validate_sni_hostname(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?;
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    if trimmed.is_empty() {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

fn read_u16_be(data: &[u8], offset: usize) -> Option<usize> {
    let b = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]) as usize)
}

fn read_u24_be(data: &[u8], offset: usize) -> Option<usize> {
    let b = data.get(offset..offset + 3)?;
    Some(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
}

/// Inspects raw TLS record bytes and determines whether a ClientHello SNI extension is present.
///
/// Handles fragmented ClientHello handshake messages split across multiple TLS handshake records.
pub fn parse_client_hello_sni(data: &[u8]) -> SniPeekResult {
    if data.is_empty() {
        return SniPeekResult::Incomplete;
    }
    if data[0] != TLS_CONTENT_HANDSHAKE {
        return SniPeekResult::Absent;
    }

    // Reassemble handshake payload across one or more TLS handshake records.
    let mut hs_payload: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut expected_hs_len: Option<usize> = None;

    while pos < data.len() {
        if data.len() - pos < 5 {
            return SniPeekResult::Incomplete;
        }
        let content_type = data[pos];
        let legacy_major = data[pos + 1];
        let record_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if content_type != TLS_CONTENT_HANDSHAKE || legacy_major != 0x03 || record_len > 16384 + 256
        {
            return SniPeekResult::Absent;
        }
        let rec_start = pos + 5;
        let rec_end = match rec_start.checked_add(record_len) {
            Some(v) => v,
            None => return SniPeekResult::Absent,
        };
        if data.len() < rec_end {
            // Even before the full record arrives, fail fast if the first byte is not ClientHello.
            if hs_payload.is_empty() && rec_start < data.len() && data[rec_start] != TLS_HANDSHAKE_CLIENT_HELLO {
                return SniPeekResult::Absent;
            }
            return SniPeekResult::Incomplete;
        }

        hs_payload.extend_from_slice(&data[rec_start..rec_end]);
        pos = rec_end;

        if expected_hs_len.is_none() && hs_payload.len() >= 4 {
            if hs_payload[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                return SniPeekResult::Absent;
            }
            let Some(msg_len) = read_u24_be(&hs_payload, 1) else {
                return SniPeekResult::Incomplete;
            };
            if msg_len > MAX_CLIENT_HELLO_PEEK {
                return SniPeekResult::Absent;
            }
            expected_hs_len = Some(4 + msg_len);
        }

        if let Some(total) = expected_hs_len
            && hs_payload.len() >= total
        {
            break;
        }
    }

    let Some(total_hs_len) = expected_hs_len else {
        return SniPeekResult::Incomplete;
    };
    if hs_payload.len() < total_hs_len {
        return SniPeekResult::Incomplete;
    }

    let body = &hs_payload[4..total_hs_len];
    let mut off = 0usize;

    // legacy_version (2) + random (32)
    if body.len() < 34 {
        return SniPeekResult::Absent;
    }
    off += 34;

    // legacy_session_id
    let Some(&sid_len_u8) = body.get(off) else {
        return SniPeekResult::Absent;
    };
    off += 1;
    let sid_len = sid_len_u8 as usize;
    off = match off.checked_add(sid_len) {
        Some(v) if v <= body.len() => v,
        _ => return SniPeekResult::Absent,
    };

    // cipher_suites
    let Some(cs_len) = read_u16_be(body, off) else {
        return SniPeekResult::Absent;
    };
    off += 2;
    if cs_len % 2 != 0 {
        return SniPeekResult::Absent;
    }
    off = match off.checked_add(cs_len) {
        Some(v) if v <= body.len() => v,
        _ => return SniPeekResult::Absent,
    };

    // legacy_compression_methods
    let Some(&comp_len_u8) = body.get(off) else {
        return SniPeekResult::Absent;
    };
    off += 1;
    let comp_len = comp_len_u8 as usize;
    off = match off.checked_add(comp_len) {
        Some(v) if v <= body.len() => v,
        _ => return SniPeekResult::Absent,
    };

    // No extensions block present
    if off == body.len() {
        return SniPeekResult::Absent;
    }

    let Some(exts_len) = read_u16_be(body, off) else {
        return SniPeekResult::Absent;
    };
    off += 2;
    let exts_end = match off.checked_add(exts_len) {
        Some(v) if v <= body.len() => v,
        _ => return SniPeekResult::Absent,
    };

    while off < exts_end {
        if exts_end - off < 4 {
            return SniPeekResult::Absent;
        }
        let Some(ext_type) = read_u16_be(body, off) else {
            return SniPeekResult::Absent;
        };
        let Some(ext_len) = read_u16_be(body, off + 2) else {
            return SniPeekResult::Absent;
        };
        off += 4;
        let ext_end = match off.checked_add(ext_len) {
            Some(v) if v <= exts_end => v,
            _ => return SniPeekResult::Absent,
        };

        if ext_type as u16 == TLS_EXT_SERVER_NAME {
            let ext_data = &body[off..ext_end];
            let Some(list_len) = read_u16_be(ext_data, 0) else {
                return SniPeekResult::Absent;
            };
            if 2 + list_len > ext_data.len() {
                return SniPeekResult::Absent;
            }
            let mut sni_off = 2usize;
            let list_end = 2 + list_len;
            while sni_off < list_end {
                if list_end - sni_off < 3 {
                    return SniPeekResult::Absent;
                }
                let name_type = ext_data[sni_off];
                let Some(name_len) = read_u16_be(ext_data, sni_off + 1) else {
                    return SniPeekResult::Absent;
                };
                sni_off += 3;
                let name_end = match sni_off.checked_add(name_len) {
                    Some(v) if v <= list_end => v,
                    _ => return SniPeekResult::Absent,
                };
                if name_type == TLS_SNI_HOST_NAME {
                    return match validate_sni_hostname(&ext_data[sni_off..name_end]) {
                        Some(host) => SniPeekResult::Hostname(host),
                        None => SniPeekResult::Absent,
                    };
                }
                sni_off = name_end;
            }
            return SniPeekResult::Absent;
        }

        off = ext_end;
    }

    SniPeekResult::Absent
}

/// Extracts the SNI hostname from a TLS ClientHello record slice, returning `None` if incomplete or absent.
#[allow(dead_code)]
pub fn extract_client_hello_sni(data: &[u8]) -> Option<String> {
    match parse_client_hello_sni(data) {
        SniPeekResult::Hostname(host) => Some(host),
        SniPeekResult::Absent | SniPeekResult::Incomplete => None,
    }
}

/// Non-destructively peeks the TLS ClientHello SNI from an incoming [`AsyncTcpStream`]
/// using `MSG_PEEK` via a cloned `std::net::TcpStream` handle.
pub async fn peek_client_hello_sni(stream: &AsyncTcpStream, timeout_dur: Duration) -> Option<String> {
    let std_sock = stream.try_clone_std().ok()?;
    let deadline = Instant::now() + timeout_dur;
    let mut buf = vec![0u8; 4096];

    loop {
        match std_sock.peek(&mut buf) {
            Ok(0) => return None,
            Ok(n) => match parse_client_hello_sni(&buf[..n]) {
                SniPeekResult::Hostname(host) => return Some(host),
                SniPeekResult::Absent => return None,
                SniPeekResult::Incomplete => {
                    if n == buf.len() && buf.len() < MAX_CLIENT_HELLO_PEEK {
                        buf.resize((buf.len() * 2).min(MAX_CLIENT_HELLO_PEEK), 0);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return None;
                    }
                    rt::sleep(Duration::from_millis(2)).await;
                }
            },
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return None;
                }
                rt::sleep(Duration::from_millis(2)).await;
            }
            Err(_) => return None,
        }
    }
}

/// Strips an optional `tcp://` scheme prefix from a passthrough upstream address.
pub fn normalize_tcp_upstream(upstream: &str) -> &str {
    let trimmed = upstream.trim();
    if let Some(rest) = trimmed.strip_prefix("tcp://") {
        rest.trim_end_matches('/')
    } else if let Some(rest) = trimmed.strip_prefix("TCP://") {
        rest.trim_end_matches('/')
    } else {
        trimmed.trim_end_matches('/')
    }
}

async fn copy_stream_one_way(
    mut reader: AsyncTcpStream,
    mut writer: AsyncTcpStream,
    writer_std: std::net::TcpStream,
) -> io::Result<u64> {
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer_std.shutdown(Shutdown::Write);
            break;
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    Ok(total)
}

/// Relays raw TCP bytes bidirectionally between `client` and `upstream_addr` (L4 TLS passthrough).
pub async fn relay_tcp_bidirectional(
    client: AsyncTcpStream,
    upstream_addr: &str,
) -> io::Result<(u64, u64)> {
    let addr = normalize_tcp_upstream(upstream_addr);
    let upstream = AsyncTcpStream::connect(addr).await?;
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);

    let client_r = client.try_clone()?;
    let client_w_std = client.try_clone_std()?;
    let upstream_r = upstream.try_clone()?;
    let upstream_w_std = upstream.try_clone_std()?;

    let c2u = rt::spawn(copy_stream_one_way(client_r, upstream, upstream_w_std));
    let u2c = rt::spawn(copy_stream_one_way(upstream_r, client, client_w_std));

    let sent = c2u
        .await
        .map_err(|e| io::Error::other(format!("passthrough task failed: {}", e)))??;
    let recv = u2c
        .await
        .map_err(|e| io::Error::other(format!("passthrough task failed: {}", e)))??;
    Ok((sent, recv))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello_record(sni: Option<&str>, split_at: Option<usize>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let name_bytes = name.as_bytes();
            let mut sni_entry = Vec::new();
            sni_entry.push(0x00); // host_name
            sni_entry.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            sni_entry.extend_from_slice(name_bytes);

            let mut sni_ext = Vec::new();
            sni_ext.extend_from_slice(&(sni_entry.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(&sni_entry);

            exts.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
            exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_ext);
        }
        // Dummy ALPN extension after SNI to confirm parser handles multiple extensions.
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&5u16.to_be_bytes());
        exts.extend_from_slice(&[0x00, 0x03, 0x02, b'h', b'2']);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(4); // session id len
        body.extend_from_slice(&[1, 2, 3, 4]);
        body.extend_from_slice(&4u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        body.push(1); // compression methods len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut out = Vec::new();
        if let Some(at) = split_at {
            let (p1, p2) = hs.split_at(at);
            for chunk in [p1, p2] {
                out.push(TLS_CONTENT_HANDSHAKE);
                out.extend_from_slice(&[0x03, 0x01]);
                out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                out.extend_from_slice(chunk);
            }
        } else {
            out.push(TLS_CONTENT_HANDSHAKE);
            out.extend_from_slice(&[0x03, 0x01]);
            out.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            out.extend_from_slice(&hs);
        }
        out
    }

    #[test]
    fn extracts_and_lowercases_sni() {
        let rec = build_client_hello_record(Some("Atlas.Example.COM."), None);
        assert_eq!(
            extract_client_hello_sni(&rec),
            Some("atlas.example.com".to_string())
        );
    }

    #[test]
    fn extracts_sni_from_fragmented_records() {
        let rec = build_client_hello_record(Some("api.webergency.dev"), Some(19));
        assert_eq!(
            extract_client_hello_sni(&rec),
            Some("api.webergency.dev".to_string())
        );
    }

    #[test]
    fn returns_incomplete_for_partial_record_and_absent_for_non_tls() {
        let rec = build_client_hello_record(Some("app.example.com"), None);
        assert_eq!(parse_client_hello_sni(&rec[..3]), SniPeekResult::Incomplete);
        assert_eq!(
            parse_client_hello_sni(&rec[..rec.len() - 1]),
            SniPeekResult::Incomplete
        );
        assert_eq!(extract_client_hello_sni(&rec[..rec.len() - 1]), None);

        assert_eq!(
            parse_client_hello_sni(b"GET / HTTP/1.1\r\n"),
            SniPeekResult::Absent
        );

        let no_sni = build_client_hello_record(None, None);
        assert_eq!(parse_client_hello_sni(&no_sni), SniPeekResult::Absent);

        let bad_sni = build_client_hello_record(Some("bad host!.com"), None);
        assert_eq!(parse_client_hello_sni(&bad_sni), SniPeekResult::Absent);
    }

    #[test]
    fn relays_tcp_passthrough_bidirectionally() {
        rt::block_on(async {
            let upstream = webergency_stack_core::net::TcpListener::bind("127.0.0.1:0")
                .unwrap();
            let upstream_addr = format!("tcp://{}", upstream.local_addr().unwrap());

            let echo_task = rt::spawn(async move {
                let (mut sock, _) = upstream.accept().await.unwrap();
                let mut buf = [0u8; 64];
                let n = sock.read(&mut buf).await.unwrap();
                sock.write_all(&buf[..n]).await.unwrap();
                let _ = sock.try_clone_std().unwrap().shutdown(Shutdown::Write);
            });

            let front = webergency_stack_core::net::TcpListener::bind("127.0.0.1:0")
                .unwrap();
            let front_addr = front.local_addr().unwrap();

            let relay_task = rt::spawn(async move {
                let (sock, _) = front.accept().await.unwrap();
                relay_tcp_bidirectional(sock, &upstream_addr).await.unwrap()
            });

            let mut client = AsyncTcpStream::connect(front_addr).await.unwrap();
            client.write_all(b"atlas-tls-hello").await.unwrap();
            let mut reply = vec![0u8; 15];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"atlas-tls-hello");
            let _ = client.try_clone_std().unwrap().shutdown(Shutdown::Write);

            let (sent, recv) = relay_task.await.unwrap();
            echo_task.await.unwrap();
            assert_eq!(sent, 15);
            assert_eq!(recv, 15);
        });
    }

    #[test]
    fn peeks_sni_without_consuming_bytes() {
        rt::block_on(async {
            let listener = webergency_stack_core::net::TcpListener::bind("127.0.0.1:0")
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let rec = build_client_hello_record(Some("peek.example.com"), None);
            let rec_send = rec.clone();

            let client_task = rt::spawn(async move {
                let mut c = AsyncTcpStream::connect(addr).await.unwrap();
                c.write_all(&rec_send).await.unwrap();
            });

            let (mut server, _) = listener.accept().await.unwrap();
            let sni = peek_client_hello_sni(&server, Duration::from_secs(2)).await;
            assert_eq!(sni, Some("peek.example.com".to_string()));

            let mut full = vec![0u8; rec.len()];
            server.read_exact(&mut full).await.unwrap();
            assert_eq!(full, rec);
            client_task.await.unwrap();
        });
    }
}
