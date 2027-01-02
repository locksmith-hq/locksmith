use super::*;

#[test]
fn a_taken_name_gets_a_number() {
    let taken = ["Work".to_owned(), "Work 2".to_owned()];
    assert_eq!(free_name("Work", &taken), "Work 3");
    assert_eq!(free_name("Home", &taken), "Home");
    let long = "x".repeat(60);
    let next = free_name(&long, std::slice::from_ref(&long));
    assert!(next.chars().count() <= 60 && next.ends_with(" 2"));
}
