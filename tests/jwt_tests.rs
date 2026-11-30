use hbb_common::tokio;
use hbbs::jwt;

#[test]
fn test_generate_token() {
    std::env::set_var("RUSTDESK_API_JWT_KEY", "testjwt");
    let token = jwt::generate_token(1, 3600).unwrap();
    assert!(!token.is_empty(), "Generated token should not be empty");
}

#[tokio::test]
async fn test_verify_token() {
    std::env::set_var("RUSTDESK_API_JWT_KEY", "testjwt");
    let token = jwt::generate_token(1, 2).unwrap();
    // let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoxLCJleHAiOjE3MzY4NzA4NjF9.u5pxmwNMrYUwtkspF1FuZj-R5ANAR9WT9_dMHuQhV0Y";
    let result = jwt::verify_token(&token);
    println!("Token Verification Result: {:?}", result);
    assert!(result.is_ok(), "Token should be valid");
}

#[test]
fn expired_malformed_and_wrong_signature_tokens_are_rejected() {
    std::env::set_var("RUSTDESK_API_JWT_KEY", "testjwt");
    assert!(jwt::verify_token(&jwt::generate_token(1, -60).unwrap()).is_err());
    assert!(jwt::verify_token("not-a-jwt").is_err());
    assert!(jwt::verify_token("").is_err());
    let claims = serde_json::json!({ "user_id": 1, "exp": chrono::Utc::now().timestamp() + 3600 });
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(), &claims,
        &jsonwebtoken::EncodingKey::from_secret(b"different-test-key"),
    ).unwrap();
    assert!(jwt::verify_token(&token).is_err());
}
