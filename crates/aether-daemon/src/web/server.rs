#![allow(unused_parens)]

use std::sync::Arc;
use webergency_stack_core::rt::net::{TcpListener, TcpStream};
use webergency_stack_core::rt::task::spawn;
use crate::web::request::{Request, Method, Uri};
use crate::web::response::ResponseBody;
use crate::web::headers::{HeaderMap, header};
use crate::web::router::Router;

pub async fn serve( listener: TcpListener, router: Router ) -> Result<(), std::io::Error>
{
    let router = Arc::new( router );

    loop
    {
        let ( stream, _ ) = listener.accept().await?;
        let router_clone = router.clone();

        spawn( async move {
            let _ = handle_connection( stream, router_clone ).await;
        } );
    }
}

async fn handle_connection( mut stream: TcpStream, router: Arc<Router> ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    let mut pooled = webergency_stack_core::net::BufferPool::acquire_http();
    let buf = pooled.as_vec_mut();
    let mut read_pos = 0;

    loop
    {
        // Read until header boundary
        let header_end = loop
        {
            if let Some( pos ) = buf[..read_pos].windows( 4 ).position( |w| w == b"\r\n\r\n" )
            {
                break Some( pos );
            }

            if( read_pos == buf.len() )
            {
                buf.resize( buf.len() * 2, 0 );
            }

            let n = stream.read( &mut buf[read_pos..] ).await?;

            if( n == 0 )
            {
                return Ok( () );
            }

            read_pos += n;
        };

        let header_end = match header_end
        {
            Some( pos ) => pos,
            None => return Ok( () ),
        };

        let header_bytes = &buf[..header_end];
        let header_str = match std::str::from_utf8( header_bytes )
        {
            Ok( s ) => s,
            Err( _ ) => return Ok( () ),
        };

        let mut lines = header_str.lines();
        let request_line = match lines.next()
        {
            Some( l ) => l,
            None => return Ok( () ),
        };

        let mut parts = request_line.split_whitespace();
        let method_str = parts.next().unwrap_or( "GET" );
        let uri_str = parts.next().unwrap_or( "/" );

        let mut headers = HeaderMap::new();

        for line in lines
        {
            if let Some( colon ) = line.find( ':' )
            {
                let key = line[..colon].trim();
                let val = line[colon + 1..].trim();
                headers.append( key, val );
            }
        }

        let content_length: usize = headers
            .get( header::CONTENT_LENGTH )
            .and_then( |h| h.0.parse().ok() )
            .unwrap_or( 0 );

        let body_start = header_end + 4;
        let mut body = Vec::with_capacity( content_length );
        let already_read_body = read_pos.saturating_sub( body_start );

        if( already_read_body > 0 )
        {
            let take = std::cmp::min( already_read_body, content_length );
            body.extend_from_slice( &buf[body_start..body_start + take] );
        }

        while( body.len() < content_length )
        {
            let mut temp = vec![0u8; content_length - body.len()];
            let n = stream.read( &mut temp ).await?;

            if( n == 0 ){ break; }

            body.extend_from_slice( &temp[..n] );
        }

        let mut req = Request::new( Method::from( method_str ), Uri::new( uri_str ) );
        req.headers = headers;
        req.body = body;

        let is_close = req
            .headers()
            .get( header::CONNECTION )
            .map( |h| h.0.eq_ignore_ascii_case( "close" ) )
            .unwrap_or( false );

        let resp = router.dispatch( req ).await;

        let status_code = resp.status.as_u16();
        let status_text = resp.status.canonical_reason().unwrap_or( "OK" );

        match resp.body
        {
            ResponseBody::Empty =>
            {
                let mut out = format!( "HTTP/1.1 {} {}\r\nContent-Length: 0\r\n", status_code, status_text );

                for ( k, v ) in resp.headers.iter()
                {
                    out.push_str( &format!( "{}: {}\r\n", k, v.0 ) );
                }

                out.push_str( "\r\n" );
                stream.write_all( out.as_bytes() ).await?;
                stream.flush().await?;
            }
            ResponseBody::Bytes( bytes ) =>
            {
                let mut out = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\n",
                    status_code,
                    status_text,
                    bytes.len()
                );

                for ( k, v ) in resp.headers.iter()
                {
                    out.push_str( &format!( "{}: {}\r\n", k, v.0 ) );
                }

                out.push_str( "\r\n" );
                stream.write_all( out.as_bytes() ).await?;
                stream.write_all( &bytes ).await?;
                stream.flush().await?;
            }
            ResponseBody::Stream( mut rx ) =>
            {
                let mut out = format!(
                    "HTTP/1.1 {} {}\r\nTransfer-Encoding: chunked\r\n",
                    status_code,
                    status_text
                );

                for ( k, v ) in resp.headers.iter()
                {
                    out.push_str( &format!( "{}: {}\r\n", k, v.0 ) );
                }

                out.push_str( "\r\n" );
                stream.write_all( out.as_bytes() ).await?;
                stream.flush().await?;

                while let Some( chunk ) = rx.recv().await
                {
                    if( chunk.is_empty() ){ continue; }

                    let chunk_hdr = format!( "{:X}\r\n", chunk.len() );

                    if( stream.write_all( chunk_hdr.as_bytes() ).await.is_err() ){ break; }
                    if( stream.write_all( &chunk ).await.is_err() ){ break; }
                    if( stream.write_all( b"\r\n" ).await.is_err() ){ break; }
                    if( stream.flush().await.is_err() ){ break; }
                }

                let _ = stream.write_all( b"0\r\n\r\n" ).await;
                let _ = stream.flush().await;

                return Ok( () );
            }
        }

        if( is_close )
        {
            return Ok( () );
        }

        // Reset buffer for next pipelined / keep-alive request
        let consumed = body_start + content_length;

        if( read_pos > consumed )
        {
            buf.copy_within( consumed..read_pos, 0 );
            read_pos -= consumed;
        }
        else
        {
            read_pos = 0;
        }
    }
}
