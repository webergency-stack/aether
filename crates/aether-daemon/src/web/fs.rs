#![allow(unused_parens)]

use std::path::{Path, PathBuf};
use crate::web::request::Request;
use crate::web::response::{Response, ResponseBody};
use crate::web::status::StatusCode;
use crate::web::headers::{HeaderMap, header};

#[derive(Clone, Debug)]
pub struct ServeDir
{
    base_dir: PathBuf,
}

impl ServeDir
{
    pub fn new( path: impl Into<PathBuf> ) -> Self
    {
        Self {
            base_dir: path.into(),
        }
    }

    pub async fn handle( &self, _req: &Request, subpath: &str ) -> Response
    {
        let clean_subpath = subpath.trim_start_matches( '/' );

        // Disallow path traversal
        if( clean_subpath.contains( ".." ) || clean_subpath.contains( '\\' ) )
        {
            return Response {
                status: StatusCode::BAD_REQUEST,
                headers: HeaderMap::new(),
                body: ResponseBody::Bytes( b"Invalid path".to_vec() ),
            };
        }

        let target_path = self.base_dir.join( clean_subpath );

        if( !target_path.is_file() )
        {
            return Response {
                status: StatusCode::NOT_FOUND,
                headers: HeaderMap::new(),
                body: ResponseBody::Bytes( b"Not Found".to_vec() ),
            };
        }

        match tokio::fs::read( &target_path ).await
        {
            Ok( bytes ) =>
            {
                let content_type = mime_for_path( &target_path );
                let mut headers = HeaderMap::new();
                headers.insert( header::CONTENT_TYPE, content_type );

                Response {
                    status: StatusCode::OK,
                    headers,
                    body: ResponseBody::Bytes( bytes ),
                }
            }
            Err( _ ) => Response {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                headers: HeaderMap::new(),
                body: ResponseBody::Bytes( b"Read error".to_vec() ),
            },
        }
    }
}

fn mime_for_path( path: &Path ) -> &'static str
{
    let ext = path
        .extension()
        .and_then( |e| e.to_str() )
        .unwrap_or( "" )
        .to_ascii_lowercase();

    match ext.as_str()
    {
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "json" => "application/json",
        "wasm" => "application/wasm",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}
