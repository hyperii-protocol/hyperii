//! Interactive Web Studio & Multi-Protocol HTTP/1.1 Gateway Server Command.

use crate::cli::print_banner;
use hyperii_bridge::{serve_http_gateway_forever, serve_http_gateway_requests};
use std::net::TcpListener;

pub fn cmd_studio(args: &[String]) {
    print_banner();
    let bind_addr = args.get(2).map(|s| s.as_str()).unwrap_or("127.0.0.1:8080");
    let max_reqs = args.get(3).and_then(|s| s.parse::<usize>().ok());
    let listener =
        TcpListener::bind(bind_addr).expect("Failed to bind HyperII Studio TCP listener");
    let local = listener
        .local_addr()
        .expect("Failed to read Studio listener address");
    println!("HyperII v3.0 Interactive Studio & 8-Protocol Gateway listening on:");
    println!("  • Web Studio UI : http://{}/v3/studio", local);
    println!("  • Health Probe  : http://{}/v3/health", local);
    println!("  • OTel Metrics  : http://{}/v3/metrics", local);
    if let Some(n) = max_reqs {
        serve_http_gateway_requests(&listener, n).expect("Studio server error");
    } else {
        serve_http_gateway_forever(&listener).expect("Studio server error");
    }
}
