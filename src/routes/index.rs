#[get("/")]
pub fn index() -> &'static str {
    "RustyACME - ACME v2 Server mit HTTP-01 Challenge"
}

#[get("/tos")]
pub fn terms_of_service() -> &'static str {
    "Terms of Service: This is a test ACME server. Use at your own risk."
}
