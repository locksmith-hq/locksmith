use super::*;

#[test]
fn names_profiles_and_algorithms_are_checked() {
    assert!(check_name("  ").is_err());
    assert!(check_name(&"x".repeat(101)).is_err());
    assert_eq!(check_name(" Acme Root ").unwrap(), "Acme Root");
    assert_eq!(algorithm(None).unwrap(), Algorithm::MlDsa65);
    assert_eq!(
        algorithm(Some("ml-dsa-65+ecdsa-p256")).unwrap(),
        Algorithm::MlDsa65EcdsaP256
    );
    assert!(algorithm(Some("rsa-2048")).is_err());
    assert_eq!(profile(None).unwrap(), Profile::Server);
    assert_eq!(
        profile(Some("server_client")).unwrap(),
        Profile::ServerClient
    );
    assert!(profile(Some("root")).is_err());
    assert!(profile(Some("intermediate")).is_err());
}

#[test]
fn names_round_trip_and_bad_ips_are_refused() {
    let n = CertificateNames {
        dns: vec!["api.example.com".into()],
        ip: vec!["10.0.0.1".into(), "::1".into()],
        email: vec![],
        uri: vec![],
    };
    let alt = n.to_alt().unwrap();
    let back = CertificateNames::from_alt(&alt);
    assert_eq!(back.ip, ["10.0.0.1", "::1"]);
    let bad = CertificateNames {
        ip: vec!["10.0.0".into()],
        ..Default::default()
    };
    assert!(bad.to_alt().is_err());
}
