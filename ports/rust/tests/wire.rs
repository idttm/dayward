use dayward::messages;
#[test]
fn hostile_duplicate_boundary() {
    for kind in [
        "message_header",
        "protocol_message",
        "connect_request",
        "connect_accept",
        "connect_ack",
        "sealed_envelope",
        "signed_envelope",
        "ask",
        "tell",
        "unpair_notice",
    ] {
        for s in [
            r#"{"x":1,"x":2}"#,
            r#"{"x":1,"\u0078":2}"#,
            r#"{"unknown":{"x":1,"x":2}}"#,
        ] {
            assert!(messages::decode(kind, s.as_bytes()).is_err(), "{kind}");
        }
    }
}
#[test]
fn validation_does_not_trim_or_normalize_unicode() {
    let v = messages::decode("tell", r#"{"text":"\u200bhello\u200b"}"#.as_bytes()).unwrap();
    assert_eq!(v["text"], "\u{200b}hello\u{200b}");
    assert!(messages::decode("tell", r#"{"text":"\u200c"}"#.as_bytes()).is_ok());
}
#[test]
fn version_and_exact_integer_guards() {
    // Dayward 0.6 spoke wire 0.1: now an unsupported version.
    let h = serde_json::json!({"protocol_version":"0.1","context_id":"c","message_id":"m","sent_at":"2026-08-01T00:00:00Z"});
    // A bare header has no version rule; a message is refused before its intent and
    // body_type are read (MESSAGES.md §9.6).
    let header = messages::normalize("message_header", &h).unwrap();
    assert_eq!(header["protocol_version"], "0.1");
    let body = serde_json::json!({"text":"hello"});
    for (intent, body_type) in [
        ("thread.message.v1", "tell"),
        ("thread.message.v1", "poll"),
        ("meet.poll.v2", "tell"),
        ("meet.poll.v2", "poll"),
    ] {
        let mut message =
            serde_json::json!({"intent":intent,"body_type":body_type,"body":body,"header":h});
        let refused = messages::normalize("protocol_message", &message);
        assert_eq!(refused.unwrap_err().0, "unsupported_protocol_version");
        message["header"]["protocol_version"] = "0.2".into();
        let known = messages::normalize("protocol_message", &message);
        let valid = (intent, body_type) == ("thread.message.v1", "tell");
        assert_eq!(known.is_ok(), valid);
    }
    let mut c = serde_json::json!({"proposal_id":"p","title":"x","slots":[{"start":"2026-08-01T00:00:00Z","end":"2026-08-01T01:00:00Z"}],"round":1});
    for token in [
        "1.000000000000000000000001",
        "1e10000000",
        "18446744073709551616",
        "-1",
        "0.000000000000001",
    ] {
        c["round"] = serde_json::from_str(token).unwrap();
        assert!(messages::normalize("counter", &c).is_err(), "{token}");
    }
}
#[test]
fn reject_cross_intent_confusion_and_unpair_wrong_mailbox() {
    let msg = serde_json::json!({"intent":"meet.invite.v1","body_type":"tell","body":{"text":"hello"},"header":{"protocol_version":"0.2","context_id":"c","message_id":"m","sent_at":"2026-08-01T00:00:00Z"}});
    assert_eq!(
        messages::normalize("protocol_message", &msg).unwrap_err().0,
        "intent_body_mismatch"
    );
    let notice = serde_json::json!({"kind":"rdv-unpair-v1","reason":"user_unpaired","pair_id":"known","sent_at":"2026-08-01T00:00:00Z"});
    assert!(messages::verify_unpair_notice(&notice, "known").is_ok());
    assert!(messages::verify_unpair_notice(&notice, "different").is_err());
}
#[test]
fn reject_duplicate_slots_after_floor_and_invalid_finalize_nonce() {
    let p = serde_json::json!({"proposal_id":"p","title":"t","slots":[{"start":"2026-08-01T00:00:00.1Z","end":"2026-08-01T01:00:00.5Z"},{"start":"2026-08-01T00:00:00Z","end":"2026-08-01T01:00:00Z"}]});
    assert!(messages::normalize("proposal", &p).is_err());
    let mut f = serde_json::json!({"proposal_id":"p","slot":{"start":"2026-08-01T00:00:00Z","end":"2026-08-01T01:00:00Z"},"nonce":"ABCDEF0123456789ABCDEF0123456789"});
    assert_eq!(
        messages::normalize("finalize", &f).unwrap()["nonce"],
        "abcdef0123456789abcdef0123456789"
    );
    f["nonce"] = "＋0000000000000000000000000000000".into();
    assert!(messages::normalize("finalize", &f).is_err());
}
#[test]
fn bom_malformed_utf8_and_lone_surrogates_are_refused() {
    assert!(messages::decode("tell", br#"{"text":"hi"}"#).is_ok());
    let refused: [&[u8]; 4] = [
        b"\xef\xbb\xbf{\"text\":\"hi\"}",
        b"{\"text\":\"\xff\"}",
        br#"{"text":"\ud800"}"#,
        br#"{"text":"\udc00\ud800"}"#,
    ];
    for bytes in refused {
        assert!(messages::decode("tell", bytes).is_err());
    }
}

#[test]
fn display_name_is_capped_in_utf8_bytes_and_senders_truncate_at_grapheme_boundaries() {
    use dayward::messages::{truncate_display_name, validate_display_name};
    // Receivers: 256 bytes is legal, 257 is not, whatever the scalar count (PROTOCOL.md §8.2).
    assert!(validate_display_name(&"a".repeat(256)).is_ok());
    assert_eq!(
        validate_display_name(&"a".repeat(257)).unwrap_err().0,
        "invalid_display_name"
    );
    let three_byte = format!("{}a", "\u{20ac}".repeat(85)); // 86 scalars, 256 bytes
    assert!(validate_display_name(&three_byte).is_ok());
    let over = format!("{}aa", "\u{20ac}".repeat(85)); // 87 scalars, 257 bytes
    assert_eq!(
        validate_display_name(&over).unwrap_err().0,
        "invalid_display_name"
    );
    // Senders: a short name is unchanged; a long one becomes the longest prefix of whole
    // extended grapheme clusters that fits, so marks, flags and ZWJ sequences stay whole.
    assert_eq!(truncate_display_name("Alice"), "Alice");
    let exact = "a".repeat(256);
    assert_eq!(truncate_display_name(&exact), exact);
    let marked = "e\u{0301}".repeat(100); // 3 bytes per cluster: 85 fit (255 bytes)
    assert_eq!(truncate_display_name(&marked), "e\u{0301}".repeat(85));
    let flags = "\u{1F1FA}\u{1F1E6}".repeat(40); // 8 bytes per flag: 32 fit (256 bytes)
    assert_eq!(
        truncate_display_name(&flags),
        "\u{1F1FA}\u{1F1E6}".repeat(32)
    );
    let mixed = format!("{}e\u{0301}", "a".repeat(255)); // the cluster would end at 258
    assert_eq!(truncate_display_name(&mixed), "a".repeat(255));
    for name in [&marked, &flags, &mixed] {
        let cut = truncate_display_name(name);
        assert!(cut.len() <= 256 && name.starts_with(cut));
        assert!(validate_display_name(cut).is_ok());
    }
}
