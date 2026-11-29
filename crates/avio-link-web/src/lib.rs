mod handlers;

use embedded_io_adapters::tokio_1::FromTokio;
use nanofish::HttpServer;
use tokio::net::TcpListener;


// The whole response is serialized into one buffer, so it must fit the largest embedded asset
// (the gzipped JS bundle, ~26 KB). Raise it if the frontend grows.
const REQUEST_BUFFER: usize = 4 * 1024;
const RESPONSE_BUFFER: usize = 48 * 1024;

pub struct WebServer {
    listener: TcpListener,
}

/// Binds the web server to the USB link only (`interface`, or the one that routes `addr`),
/// so nothing on the Wi-Fi AP can reach it.
pub async fn new_web_server(
    addr: &str,
    interface: Option<&str>,
) -> std::io::Result<WebServer> {
    Ok(WebServer {
        listener: avio_link_tcp::bind_listener(addr, interface)?,
    })
}

impl WebServer {
    pub async fn run(self) -> std::io::Result<()> {
        loop {
            let (stream, _) = self.listener.accept().await?;

            tokio::spawn(async move {
                let mut stream = FromTokio::new(stream);
                let mut handler = handlers::WebHandler::default();

                if let Err(e) = HttpServer::<REQUEST_BUFFER, RESPONSE_BUFFER>::new()
                    .handle_connection(&mut stream, &mut handler)
                    .await
                {
                    eprintln!("HTTP: {e:?}");
                }
            });
        }
    }
}