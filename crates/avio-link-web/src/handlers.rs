use embedded_io_async::{Read, Write};
use nanofish::{
    Error, HttpHandler, HttpRequest, RequestBody,
    ServerResponse, ServerResponseBuilder, StatusCode, mime_for_extension,
};
use rust_embed::{EmbeddedFile, RustEmbed};

#[derive(RustEmbed)]
#[folder = "frontend/dist/"]
struct Frontend;

// The response borrows its body from the handler, so the served file is kept here.
#[derive(Default)]
pub struct WebHandler {
    file: Option<EmbeddedFile>,
}

impl HttpHandler for WebHandler {
    async fn handle_request<S: Read + Write>(
        &mut self,
        request: &HttpRequest<'_>,
        _body: &mut RequestBody<'_, S>,
    ) -> Result<ServerResponse<'_>, Error> {
        match request.path {
            "/api/status" => {
                ServerResponseBuilder::new()
                    .json(r#"{"status":"online","device":"Avio Link"}"#)?
                    .build()
            }
            path => {
                let encodings = request.header("Accept-Encoding").unwrap_or("");
                let name = path.trim_start_matches('/');
                let name = if name.is_empty() { "index.html" } else { name };
                let has_extension = name.rsplit('/').next().is_some_and(|f| f.contains('.'));

                // Files by name; extension-less paths fall back to the SPA entry point.
                let (name, (file, encoding)) = match lookup(name, encodings) {
                    Some(found) => (name, found),
                    None if !has_extension && !name.starts_with("api/") => match lookup("index.html", encodings) {
                        Some(found) => ("index.html", found),
                        None => return not_found(),
                    },
                    None => return not_found(),
                };

                let mime = mime_for_extension(name.rsplit_once('.').map_or("", |(_, e)| e));
                let file = self.file.insert(file);
                let mut response = ServerResponseBuilder::new().content_type(mime)?;
                if let Some(encoding) = encoding {
                    response = response.header("Content-Encoding", encoding)?;
                }
                response.binary(&file.data).build()
            }
        }
    }
}

/// An embedded file, preferring a precompressed copy the client accepts (brotli, then gzip).
/// The second value is the `Content-Encoding` to send, `None` for the plain file.
fn lookup(name: &str, accept: &str) -> Option<(EmbeddedFile, Option<&'static str>)> {
    let accepts = |coding: &str| accept.split(',').any(|c| c.trim().split(';').next() == Some(coding));

    [("br", ".br"), ("gzip", ".gz")]
        .into_iter()
        .filter(|(coding, _)| accepts(coding))
        .find_map(|(coding, ext)| Frontend::get(&format!("{name}{ext}")).map(|file| (file, Some(coding))))
        .or_else(|| Frontend::get(name).map(|file| (file, None)))
}

fn not_found<'a>() -> Result<ServerResponse<'a>, Error> {
    ServerResponseBuilder::new().status(StatusCode::NotFound).build()
}
