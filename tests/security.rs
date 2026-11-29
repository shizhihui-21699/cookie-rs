//! Security-focused regression and property tests.
//!
//! These tests exercise the public API only, as a downstream crate would, and
//! focus on the places where a server and a browser can disagree about what a
//! cookie means.

#![allow(clippy::needless_range_loop)]

use std::time::{Duration, SystemTime};

use cookie::{Cookie, CookieJar, ParseError};

// -------------------------------------------------------------------------
// Property tests
// -------------------------------------------------------------------------

#[cfg(feature = "percent-encode")]
mod properties {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::Config as ProptestConfig;

    proptest! {
        #![proptest_config(ProptestConfig { cases: 1024, ..ProptestConfig::default() })]

        /// Whatever a cookie's name and value, percent-encoding them and
        /// percent-decoding the result must recover them exactly. This is the
        /// property the signed and private jars rely on: the sealed value is
        /// written with `encoded()` and read back with `parse_encoded()`.
        #[test]
        fn encode_then_parse_roundtrips(
            name in prop::collection::vec(any::<char>(), 1..16)
                .prop_map(|v| v.into_iter().collect::<String>()),
            value in prop::collection::vec(any::<char>(), 0..48)
                .prop_map(|v| v.into_iter().collect::<String>()),
        ) {
            let cookie = Cookie::new(name, value);
            let string = cookie.encoded().to_string();
            let parsed = Cookie::parse_encoded(&string)
                .unwrap_or_else(|e| panic!("failed to parse {:?}: {}", string, e));

            prop_assert_eq!(parsed.name(), cookie.name());
            prop_assert_eq!(parsed.value(), cookie.value());
        }

        /// The same, through the `Cookie` header iterator a server uses.
        #[test]
        fn split_encode_then_parse_roundtrips(
            name in prop::collection::vec(any::<char>(), 1..12)
                .prop_map(|v| v.into_iter().collect::<String>()),
            value in prop::collection::vec(any::<char>(), 0..32)
                .prop_map(|v| v.into_iter().collect::<String>()),
        ) {
            let cookie = Cookie::new(name, value);
            let header = format!("unrelated=1; {}; trailing=2", cookie.encoded().stripped());
            let parsed: Vec<_> = Cookie::split_parse_encoded(&header)
                .collect::<Result<_, _>>()
                .unwrap_or_else(|e| panic!("failed to parse {:?}: {}", header, e));

            prop_assert_eq!(parsed.len(), 3);
            prop_assert_eq!(parsed[1].name(), cookie.name());
            prop_assert_eq!(parsed[1].value(), cookie.value());
        }

        /// Encoding a bare cookie's name and value can never inject an
        /// attribute: the written pair contains no `;`, no whitespace, no
        /// control character, and exactly one `=`.
        #[test]
        fn encoded_cannot_inject(
            name in prop::collection::vec(any::<char>(), 1..16)
                .prop_map(|v| v.into_iter().collect::<String>()),
            value in prop::collection::vec(any::<char>(), 0..48)
                .prop_map(|v| v.into_iter().collect::<String>()),
        ) {
            let string = Cookie::new(name, value).encoded().stripped().to_string();
            prop_assert!(!string.contains(';'), "{:?}", string);
            prop_assert!(!string.chars().any(|c| c.is_control()), "{:?}", string);
            prop_assert!(!string.chars().any(|c| c.is_whitespace()), "{:?}", string);
            prop_assert_eq!(string.matches('=').count(), 1, "{:?}", string);
        }

        /// Parsing arbitrary input never panics, whether or not it decodes.
        #[test]
        fn parsing_never_panics(input in "\\PC{0,64}") {
            let _ = Cookie::parse(&input);
            let _ = Cookie::parse_encoded(&input);
            let _ = Cookie::split_parse(&input).count();
            let _ = Cookie::split_parse_encoded(&input).count();
        }

        /// Decoding arbitrary byte strings (lossily made valid UTF-8) never
        /// panics either.
        #[test]
        fn parsing_never_panics_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let input = String::from_utf8_lossy(&bytes);
            let _ = Cookie::parse(&*input);
            let _ = Cookie::parse_encoded(&*input);
            let _ = Cookie::split_parse_encoded(&*input).count();
        }
    }
}

/// Random secrets for the secure jar tests, without depending on the RNG.
#[cfg(any(feature = "signed", feature = "private"))]
fn key(seed: u8) -> cookie::Key {
    cookie::Key::from(&(0..64).map(|i| i ^ seed).collect::<Vec<_>>())
}

#[cfg(feature = "signed")]
mod signed_properties {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::Config as ProptestConfig;

    /// A buffer of printable ASCII: flipping any byte keeps a valid `str`.
    fn printable(max: usize) -> impl Strategy<Value = String> {
        proptest::collection::vec(0x20u8..=0x7e, 0..max)
            .prop_map(|v| String::from_utf8(v).expect("ascii"))
    }

    fn flip(value: &str, index: usize) -> String {
        let mut bytes = value.as_bytes().to_vec();
        bytes[index] = if bytes[index] == b'!' { b'?' } else { b'!' };
        String::from_utf8(bytes).expect("ascii stays ascii")
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

        /// Signing then verifying with the same key recovers the value.
        #[test]
        fn sign_verify_roundtrips(name in printable(16), value in printable(32)) {
            let key = key(0);
            let mut jar = CookieJar::new();
            jar.signed_mut(&key).add((name.clone(), value.clone()));
            let recovered = jar.signed(&key).get(&name).unwrap().value().to_string();
            prop_assert_eq!(recovered, value);
        }

        /// Flipping any single byte of a signed value either fails to verify
        /// or recovers exactly the original value: no tampering can yield a
        /// different accepted value.
        #[test]
        fn any_byte_flip_is_rejected(
            name in printable(12),
            value in printable(24),
            index in 0usize..64,
        ) {
            let key = key(1);
            let mut jar = CookieJar::new();
            jar.signed_mut(&key).add((name.clone(), value.clone()));

            let sealed = jar.get(&name).unwrap().value().to_string();
            prop_assume!(!sealed.is_empty());
            let index = index % sealed.len();
            let mutated = flip(&sealed, index);

            match jar.signed(&key).verify(Cookie::new(name.clone(), mutated)) {
                None => {}
                Some(cookie) => prop_assert_eq!(cookie.value(), value.as_str()),
            }
        }

        /// Changing a signed cookie's name never verifies, even with the exact
        /// signed value for a different name.
        #[test]
        fn name_is_bound(
            name in printable(12),
            other in printable(12),
            value in printable(16),
        ) {
            prop_assume!(name != other);
            let key = key(2);
            let mut jar = CookieJar::new();
            jar.signed_mut(&key).add((name.clone(), value.clone()));

            let sealed = jar.get(&name).unwrap().value().to_string();
            prop_assert!(jar.signed(&key).verify(Cookie::new(other, sealed)).is_none());
        }
    }

    #[test]
    fn wrong_key_does_not_verify() {
        let a = key(3);
        let b = key(4);
        assert_ne!(a, b);

        let mut jar = CookieJar::new();
        jar.signed_mut(&a).add(("session", "admin"));
        assert_eq!(jar.signed(&a).get("session").unwrap().value(), "admin");
        assert!(jar.signed(&b).get("session").is_none());
    }

    #[test]
    fn cross_name_forgery_is_rejected() {
        // A value legitimately signed for a low-value cookie must not be
        // accepted as the value of a high-value cookie.
        let key = key(5);
        let mut jar = CookieJar::new();
        jar.signed_mut(&key).add(("theme", "dark"));

        let signed_theme = jar.get("theme").unwrap().value().to_string();
        jar.add(("session", signed_theme));
        assert!(jar.signed(&key).get("session").is_none());

        // The same, with the roles reversed via `verify()`.
        let cookie = Cookie::new("session", jar.get("theme").unwrap().value().to_string());
        assert!(jar.signed(&key).verify(cookie).is_none());
    }
}

#[cfg(feature = "private")]
mod private_properties {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::Config as ProptestConfig;

    fn printable(max: usize) -> impl Strategy<Value = String> {
        proptest::collection::vec(0x20u8..=0x7e, 0..max)
            .prop_map(|v| String::from_utf8(v).expect("ascii"))
    }

    fn flip(value: &str, index: usize) -> String {
        let mut bytes = value.as_bytes().to_vec();
        bytes[index] = if bytes[index] == b'!' { b'?' } else { b'!' };
        String::from_utf8(bytes).expect("ascii stays ascii")
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

        /// Encrypting then decrypting with the same key recovers the value.
        #[test]
        fn encrypt_decrypt_roundtrips(name in printable(16), value in printable(32)) {
            let key = key(6);
            let mut jar = CookieJar::new();
            jar.private_mut(&key).add((name.clone(), value.clone()));
            let recovered = jar.private(&key).get(&name).unwrap().value().to_string();
            prop_assert_eq!(recovered, value);
        }

        /// The sealed value is not the plaintext, and sealing the same value
        /// twice yields different results (random nonce).
        #[test]
        fn value_is_confidential(value in printable(24)) {
            let key = key(7);
            let mut jar = CookieJar::new();
            jar.private_mut(&key).add(("name", value.clone()));
            let first = jar.get("name").unwrap().value().to_string();
            prop_assert_ne!(&first, &value);

            jar.private_mut(&key).add(("name", value.clone()));
            let second = jar.get("name").unwrap().value().to_string();
            prop_assert_ne!(&first, &second);

            // The plaintext does not appear as a contiguous run when long.
            if value.len() >= 8 {
                prop_assert!(!first.contains(&value));
            }
        }

        /// Flipping any single byte of a sealed value either fails to decrypt
        /// or recovers exactly the original value.
        #[test]
        fn any_byte_flip_is_rejected(
            name in printable(12),
            value in printable(24),
            index in 0usize..64,
        ) {
            let key = key(8);
            let mut jar = CookieJar::new();
            jar.private_mut(&key).add((name.clone(), value.clone()));

            let sealed = jar.get(&name).unwrap().value().to_string();
            prop_assume!(!sealed.is_empty());
            let index = index % sealed.len();
            let mutated = flip(&sealed, index);

            match jar.private(&key).decrypt(Cookie::new(name.clone(), mutated)) {
                None => {}
                Some(cookie) => prop_assert_eq!(cookie.value(), value.as_str()),
            }
        }

        /// A sealed value is bound to its cookie's name.
        #[test]
        fn name_is_bound(
            name in printable(12),
            other in printable(12),
            value in printable(16),
        ) {
            prop_assume!(name != other);
            let key = key(9);
            let mut jar = CookieJar::new();
            jar.private_mut(&key).add((name.clone(), value.clone()));

            let sealed = jar.get(&name).unwrap().value().to_string();
            prop_assert!(jar.private(&key).decrypt(Cookie::new(other, sealed)).is_none());
        }
    }

    #[test]
    fn wrong_key_does_not_decrypt() {
        let a = key(10);
        let b = key(11);
        assert_ne!(a, b);

        let mut jar = CookieJar::new();
        jar.private_mut(&a).add(("session", "admin"));
        assert_eq!(jar.private(&a).get("session").unwrap().value(), "admin");
        assert!(jar.private(&b).get("session").is_none());
    }

    #[test]
    fn cross_name_decryption_is_rejected() {
        let key = key(12);
        let mut jar = CookieJar::new();
        jar.private_mut(&key).add(("theme", "dark"));

        let sealed = jar.get("theme").unwrap().value().to_string();
        jar.add(("session", sealed));
        assert!(jar.private(&key).get("session").is_none());
    }
}

// -------------------------------------------------------------------------
// Browser/server disagreement: adversarial inputs
// -------------------------------------------------------------------------

#[cfg(feature = "percent-encode")]
#[test]
fn percent_encoded_prefix_is_rejected() {
    // A browser never percent-decodes a cookie's name, so `%5F%5FHost-x` is
    // just an ordinary cookie to it. If a server decoded the name to
    // `__Host-x`, it would apply the `__Host-` trust rules to a cookie that
    // was never held to them.
    let names = [
        "%5F%5FHost-session",
        "_%5FHost-session",
        "__%48ost-session",
        "__Host%2Dsession",
        "%5f%5fhost-session",
        "%5F%5FSecure-session",
        "__Secur%65-session",
        "%5F%5FHttp-session",
        "%5F%5FHost-Http-session",
    ];

    for name in names {
        assert_eq!(
            Cookie::parse_encoded(format!("{}=v", name)),
            Err(ParseError::EncodedPrefix),
            "{:?}",
            name,
        );

        // Parsing without decoding keeps the name as the browser saw it.
        let raw = Cookie::parse(format!("{}=v", name)).unwrap();
        assert_eq!(raw.name(), name);

        // The same rejection applies within a `Cookie` header.
        let header = format!("a=1; {}=v; b=2", name);
        let results: Vec<_> = Cookie::split_parse_encoded(&header).collect();
        assert_eq!(results[0].as_ref().unwrap().name(), "a");
        assert_eq!(results[1], Err(ParseError::EncodedPrefix));
        assert_eq!(results[2].as_ref().unwrap().name(), "b");
    }

    // A name that already has the prefix before decoding is fine.
    let cookie = Cookie::parse_encoded("__Host-session=abc").unwrap();
    assert_eq!(cookie.name(), "__Host-session");
    let cookie = Cookie::parse_encoded("__Host-%73ession=abc").unwrap();
    assert_eq!(cookie.name(), "__Host-session");
}

#[test]
fn unicode_whitespace_is_not_trimmed() {
    // Only spaces and horizontal tabs are whitespace in RFC 6265. Trimming
    // other Unicode whitespace makes the server see a different name than the
    // browser, in particular turning `\u{a0}__Host-x` into `__Host-x`.
    let spaces = ['\u{85}', '\u{a0}', '\u{2003}', '\u{2028}', '\u{3000}', '\u{200b}'];

    for space in spaces {
        let string = format!("{0}__Host-session=v{0}", space);
        let cookie = Cookie::parse(&string).unwrap();
        assert_ne!(cookie.name(), "__Host-session", "{:?}", string);
        assert!(cookie.name().starts_with(space), "{:?}", string);

        // And such an attribute is not recognized.
        let string = format!("a=b;{0}HttpOnly; Secure{0}", space);
        let cookie = Cookie::parse(&string).unwrap();
        assert_eq!((cookie.http_only(), cookie.secure()), (None, None), "{:?}", string);

        // A space or tab is trimmed, as expected.
        let cookie = Cookie::parse(" a=b ").unwrap();
        assert_eq!(cookie.name(), "a");
    }

    let cookie = Cookie::parse("\t__Host-session=v\t").unwrap();
    assert_eq!(cookie.name(), "__Host-session");
}

#[test]
fn empty_max_age_is_ignored() {
    // `Max-Age=` (and `Max-Age=-`) are malformed. The previous behaviour read
    // an empty value as `u64::MAX` seconds, i.e. a cookie that never expires.
    for string in ["a=b; Max-Age=", "a=b; Max-Age= ", "a=b; Max-Age=-", "a=b; Max-Age=+1"] {
        let cookie = Cookie::parse(string).unwrap();
        assert_eq!(cookie.max_age(), None, "{:?}", string);
    }

    // A negative value is a removal, not an overflow to "forever".
    let cookie = Cookie::parse("a=b; Max-Age=-1").unwrap();
    assert_eq!(cookie.max_age(), Some(Duration::ZERO));
}

#[test]
fn huge_max_age_is_clamped_and_roundtrips() {
    // Writing `Max-Age` as `u64::MAX` is not readable by every client, and a
    // value that is parsed, written, and parsed again must not change.
    for value in [u64::MAX as u128, 1u128 << 100, i64::MAX as u128 + 1] {
        let cookie = Cookie::parse(format!("a=b; Max-Age={}", value)).unwrap();
        assert_eq!(cookie.max_age(), Some(Duration::from_secs(i64::MAX as u64)));

        let string = cookie.unescaped().to_string();
        assert!(string.ends_with(&format!("; Max-Age={}", i64::MAX)), "{}", string);

        let reparsed = Cookie::parse(&string).unwrap();
        assert_eq!(reparsed.max_age(), cookie.max_age());
        assert_eq!(reparsed, cookie);
    }
}

#[test]
fn expires_before_epoch_is_written_as_epoch() {
    // Some clients treat a date before the Unix epoch as a session cookie
    // rather than as an expired one, so a removal cookie could be resurrected.
    for before in [Duration::from_secs(1), Duration::from_secs(86_400)] {
        let Some(expires) = SystemTime::UNIX_EPOCH.checked_sub(before) else { continue };
        let cookie = Cookie::build(("a", "b")).expires(expires).build();
        let string = cookie.unescaped().to_string();
        assert!(string.ends_with("Expires=Thu, 01 Jan 1970 00:00:00 GMT"), "{}", string);

        // Reading it back yields a time at or before the epoch: expired.
        let parsed = Cookie::parse(&string).unwrap();
        assert!(parsed.expires_datetime().is_some_and(|t| t <= SystemTime::UNIX_EPOCH));
    }
}

#[test]
fn cookie_equality_compares_same_site_and_path_case() {
    // `SameSite` is part of a cookie's identity.
    let strict = Cookie::parse("a=b; SameSite=Strict").unwrap();
    let lax = Cookie::parse("a=b; SameSite=Lax").unwrap();
    let none = Cookie::parse("a=b; SameSite=None").unwrap();
    let bare = Cookie::new("a", "b");
    assert_ne!(strict, lax);
    assert_ne!(strict, none);
    assert_ne!(lax, none);
    assert_ne!(bare, lax);

    // `Path` is case-sensitive; `Domain` is not.
    let upper = Cookie::parse("a=b; Path=/Admin").unwrap();
    let lower = Cookie::parse("a=b; Path=/admin").unwrap();
    assert_ne!(upper, lower);

    let d1 = Cookie::parse("a=b; Domain=Example.COM").unwrap();
    let d2 = Cookie::parse("a=b; Domain=example.com").unwrap();
    assert_eq!(d1, d2);
}

#[test]
fn control_characters_are_rejected_everywhere() {
    for byte in (0x00u8..=0x08).chain(0x0A..=0x1F).chain([0x7F]) {
        let c = byte as char;
        for case in [
            format!("fo{}o=bar", c),
            format!("foo=ba{}r", c),
            format!("foo=bar; Path=/a{}b", c),
            format!("{}foo=bar", c),
        ] {
            assert_eq!(Cookie::parse(&case), Err(ParseError::InvalidControl), "{:?}", case);
        }
    }

    // A header-injection attempt through CRLF is rejected outright.
    assert_eq!(
        Cookie::parse("a=b\r\nSet-Cookie: admin=1"),
        Err(ParseError::InvalidControl),
    );
}

// -------------------------------------------------------------------------
// Cookie prefixes
// -------------------------------------------------------------------------

mod prefixes {
    use super::*;
    use cookie::prefix::{Host, Secure};

    #[test]
    fn host_conforms_on_add() {
        let mut jar = CookieJar::new();
        jar.prefixed_mut(Host).add(
            Cookie::build(("session", "v"))
                .secure(false)
                .path("/evil")
                .domain("attacker.example"),
        );

        // Stored under the prefixed name, with conforming attributes.
        let stored = jar.get("__Host-session").unwrap();
        assert_eq!(stored.secure(), Some(true));
        assert_eq!(stored.path(), Some("/"));
        assert_eq!(stored.domain(), None);

        // Retrieved with the prefix removed.
        let got = jar.prefixed(Host).get("session").unwrap();
        assert_eq!(got.name(), "session");
        assert_eq!(got.value(), "v");
    }

    #[test]
    fn secure_conforms_on_add_but_keeps_path_and_domain() {
        let mut jar = CookieJar::new();
        jar.prefixed_mut(Secure).add(
            Cookie::build(("session", "v")).secure(false).path("/app").domain("example.com"),
        );

        let stored = jar.get("__Secure-session").unwrap();
        assert_eq!(stored.secure(), Some(true));
        assert_eq!(stored.path(), Some("/app"));
        assert_eq!(stored.domain(), Some("example.com"));
    }

    #[test]
    fn prefix_names_are_case_sensitive() {
        // RFC 6265bis prefix matching is case-sensitive. A cookie named with a
        // lowercase prefix is a distinct, unprotected cookie.
        let mut jar = CookieJar::new();
        jar.add_original(("__host-session", "lower"));
        jar.add_original(("__HOST-session", "upper"));

        assert!(jar.prefixed(Host).get("session").is_none());
        assert_eq!(jar.get("__host-session").unwrap().value(), "lower");
    }

    #[test]
    fn remove_uses_prefixed_name() {
        let mut jar = CookieJar::new();
        jar.prefixed_mut(Host).add(("session", "v"));
        assert!(jar.prefixed(Host).get("session").is_some());

        jar.prefixed_mut(Host).remove("session");
        assert!(jar.prefixed(Host).get("session").is_none());
    }

    #[cfg(feature = "signed")]
    #[test]
    fn prefixed_get_does_not_verify_signed_cookies() {
        // A signed value is bound to the full, prefixed name. `get()` strips
        // the prefix, so the stripped cookie no longer verifies. Use the full
        // name with the signed jar to read a prefixed, signed cookie.
        let key = super::key(20);
        let mut jar = CookieJar::new();
        {
            let mut signed = jar.signed_mut(&key);
            signed.add(("__Host-session", "v"));
        }

        let stripped = jar.prefixed(Host).get("session").unwrap();
        assert_eq!(stripped.name(), "session");
        assert!(jar.signed(&key).verify(stripped).is_none());

        // The full-name access path works.
        assert_eq!(jar.signed(&key).get("__Host-session").unwrap().value(), "v");
    }

    #[cfg(feature = "private")]
    #[test]
    fn prefixed_get_does_not_decrypt_private_cookies() {
        let key = super::key(21);
        let mut jar = CookieJar::new();
        {
            let mut private = jar.private_mut(&key);
            private.add(("__Host-session", "v"));
        }

        let stripped = jar.prefixed(Host).get("session").unwrap();
        assert!(jar.private(&key).decrypt(stripped).is_none());
        assert_eq!(jar.private(&key).get("__Host-session").unwrap().value(), "v");
    }

    #[cfg(feature = "signed")]
    #[test]
    fn prefixed_inbound_cookie_is_not_conformed() {
        // `conform()` only runs on the way out. A cookie seeded from a client's
        // `Cookie` header, as servers commonly do, is returned as-is: the
        // prefix jar is not a validation layer for untrusted input.
        let mut jar = CookieJar::new();
        jar.add_original(
            Cookie::build(("__Host-session", "injected"))
                .secure(false)
                .path("/evil")
                .build(),
        );

        let got = jar.prefixed(Host).get("session").unwrap();
        assert_eq!(got.secure(), Some(false));
        assert_eq!(got.path(), Some("/evil"));
    }
}

// -------------------------------------------------------------------------
// Secure jars: `add_original` trusts what it is given
// -------------------------------------------------------------------------

#[cfg(feature = "signed")]
#[test]
fn signed_add_original_signs_untrusted_input() {
    // A jar seeded from a client's `Cookie` header must use the *parent*
    // jar's `add_original()`. Using the signed child jar's `add_original()`
    // signs the client's value, turning forged input into a valid session.
    let key = key(30);

    // Correct: an untrusted cookie is not trusted by the signed jar.
    let mut jar = CookieJar::new();
    jar.add_original(Cookie::new("session", "attacker"));
    assert!(jar.signed(&key).get("session").is_none());

    // Incorrect: the same cookie, added through the child jar, is signed.
    let mut jar = CookieJar::new();
    jar.signed_mut(&key).add_original(Cookie::new("session", "attacker"));
    assert_eq!(jar.signed(&key).get("session").unwrap().value(), "attacker");
}

#[cfg(feature = "private")]
#[test]
fn private_add_original_encrypts_untrusted_input() {
    let key = key(31);

    let mut jar = CookieJar::new();
    jar.add_original(Cookie::new("session", "attacker"));
    assert!(jar.private(&key).get("session").is_none());

    let mut jar = CookieJar::new();
    jar.private_mut(&key).add_original(Cookie::new("session", "attacker"));
    assert_eq!(jar.private(&key).get("session").unwrap().value(), "attacker");
}

// -------------------------------------------------------------------------
// End-to-end: what a gateway actually does with the wire format
// -------------------------------------------------------------------------

#[cfg(all(feature = "signed", feature = "percent-encode"))]
#[test]
fn signed_cookie_survives_the_wire() {
    // Sign -> write `Set-Cookie` with `encoded()` -> read the `Cookie` header
    // with `split_parse_encoded()` -> verify. Names and values that need
    // percent-encoding must still verify: the signature covers the *decoded*
    // name and value.
    let key = key(40);
    let (name, value) = ("my session id", "a;b%c d");

    let mut outbound = CookieJar::new();
    outbound.signed_mut(&key).add((name, value));
    let set_cookie = outbound.delta().next().unwrap().encoded().stripped().to_string();
    assert!(set_cookie.starts_with("my%20session%20id="), "{:?}", set_cookie);

    // The client echoes the name/value pair back in its `Cookie` header.
    let mut inbound = CookieJar::new();
    for cookie in Cookie::split_parse_encoded(&set_cookie) {
        inbound.add_original(cookie.unwrap().into_owned());
    }

    assert_eq!(inbound.signed(&key).get(name).unwrap().value(), value);
}

#[cfg(all(feature = "private", feature = "percent-encode"))]
#[test]
fn private_cookie_survives_the_wire() {
    let key = key(41);
    let (name, value) = ("my session id", "a;b%c d");

    let mut outbound = CookieJar::new();
    outbound.private_mut(&key).add((name, value));
    let set_cookie = outbound.delta().next().unwrap().encoded().stripped().to_string();

    let mut inbound = CookieJar::new();
    for cookie in Cookie::split_parse_encoded(&set_cookie) {
        inbound.add_original(cookie.unwrap().into_owned());
    }

    assert_eq!(inbound.private(&key).get(name).unwrap().value(), value);
}

#[cfg(all(feature = "signed", feature = "percent-encode"))]
#[test]
fn signed_cookie_fails_when_read_with_the_wrong_parser() {
    // Writing with `encoded()` and reading with `parse()` (no decoding) leaves
    // the name percent-encoded. The signature covers the decoded name, so the
    // cookie must then fail to verify rather than verify under a wrong name.
    let key = key(42);
    let mut outbound = CookieJar::new();
    outbound.signed_mut(&key).add(("my session", "v"));
    let set_cookie = outbound.delta().next().unwrap().encoded().stripped().to_string();

    let mut inbound = CookieJar::new();
    for cookie in Cookie::split_parse(&set_cookie) {
        inbound.add_original(cookie.unwrap().into_owned());
    }

    assert!(inbound.signed(&key).get("my session").is_none());
    assert!(inbound.signed(&key).get("my%20session").is_none());
}
