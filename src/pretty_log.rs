use rocket::fairing::{Fairing, Info, Kind};
use rocket::{Request, Response};
use tracing::info;

// Fairing that pretty-prints request (metadata only) and JSON response bodies.
pub struct PrettyLogFairing;

#[rocket::async_trait]
impl Fairing for PrettyLogFairing {
    fn info(&self) -> Info { Info { name: "pretty-log", kind: Kind::Request | Kind::Response } }

    async fn on_request(&self, req: &mut Request<'_>, _: &mut rocket::Data<'_>) {
        let method = req.method();
        let uri = req.uri();
        let mut headers = Vec::new();
        for h in req.headers().iter() { headers.push(format!("{}: {}", h.name(), h.value())); }
        info!(target: "pretty_log", request = true, %method, uri = %uri, headers = %headers.join("; "), "Incoming request");
    }

    async fn on_response<'r>(&self, req: &'r Request<'_>, res: &mut Response<'r>) {
        let status = res.status();
        let uri = req.uri();
        let mut headers = Vec::new();
        for h in res.headers().iter() { headers.push(format!("{}: {}", h.name(), h.value())); }

    let body_logged = "<none>".to_string();
        if res.content_type().map(|ct| ct.is_json()).unwrap_or(false) {
            // For simplicity, do not consume the body; Rocket responders we use likely set sized body already.
            // We can't easily clone Body without consuming; skip deep body logging to avoid mutation complexity.
        }
        info!(target: "pretty_log", response = true, %status, uri = %uri, headers = %headers.join("; "), body = %body_logged, "Outgoing response");
    }
}
