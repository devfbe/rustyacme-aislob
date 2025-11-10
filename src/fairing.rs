use rocket::{fairing::{Fairing, Info, Kind}, Request, Data, Response};
use tracing::Span;
use uuid::Uuid;

pub struct RequestIdFairing;

#[rocket::async_trait]
impl Fairing for RequestIdFairing {
    fn info(&self) -> Info { Info { name: "request-id", kind: Kind::Request | Kind::Response } }
    async fn on_request(&self, req: &mut Request<'_>, _: &mut Data<'_>) {
        let incoming = req.headers().get_one("X-Request-Id").map(|s| s.to_string());
        let id = incoming.unwrap_or_else(|| Uuid::new_v4().to_string());
        req.local_cache(|| id.clone());
        Span::current().record("request_id", &tracing::field::display(&id));
    }
    async fn on_response<'r>(&self, req: &'r Request<'_>, res: &mut Response<'r>) {
        let id_ref: &String = req.local_cache(|| String::new());
        if !id_ref.is_empty() {
            res.set_raw_header("X-Request-Id", id_ref.clone());
        }
    }
}