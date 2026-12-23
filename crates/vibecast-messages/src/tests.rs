//! Parsing and serialization parity tests for the Cast JSON models.

use serde_json::{json, Value};

use crate::*;

#[test]
fn parses_connect_via_discriminated_union() {
    let msg: ConnectionMessage =
        serde_json::from_value(json!({"type": "CONNECT", "userAgent": "chrome"})).unwrap();
    assert!(matches!(msg, ConnectionMessage::Connect(_)));

    let msg: ConnectionMessage =
        serde_json::from_value(json!({"type": "CLOSE", "reasonCode": 5})).unwrap();
    assert!(matches!(msg, ConnectionMessage::Close(_)));
}

#[test]
fn close_message_serializes_with_and_without_reason_code() {
    let close = CloseMessage::new();
    let value = serde_json::to_value(&close).unwrap();
    assert_eq!(value, json!({"type": "CLOSE"}));

    let default_close = CloseMessage::default();
    assert_eq!(
        serde_json::to_value(&default_close).unwrap(),
        json!({"type": "CLOSE"})
    );

    let mut with_reason = CloseMessage::new();
    with_reason.reason_code = Some(5);
    assert_eq!(
        serde_json::to_value(&with_reason).unwrap(),
        json!({"type": "CLOSE", "reasonCode": 5})
    );
}

#[test]
fn parses_receiver_requests_and_ignores_unknown_fields() {
    let req: ReceiverRequest =
        serde_json::from_value(json!({"type": "GET_STATUS", "requestId": 7, "extra": true}))
            .unwrap();
    match req {
        ReceiverRequest::GetStatus(r) => assert_eq!(r.request_id, 7),
        _ => panic!("expected GET_STATUS"),
    }
}

#[test]
fn stop_request_accepts_present_missing_empty_and_null_session_id() {
    let with_id: ReceiverRequest =
        serde_json::from_value(json!({"type": "STOP", "requestId": 1, "sessionId": "abc"}))
            .unwrap();
    match with_id {
        ReceiverRequest::Stop(r) => {
            assert_eq!(r.request_id, 1);
            assert_eq!(r.session_id.as_deref(), Some("abc"));
        }
        _ => panic!("expected STOP"),
    }

    let missing: ReceiverRequest =
        serde_json::from_value(json!({"type": "STOP", "requestId": 2})).unwrap();
    match missing {
        ReceiverRequest::Stop(r) => {
            assert_eq!(r.request_id, 2);
            assert_eq!(r.session_id, None);
        }
        _ => panic!("expected STOP"),
    }

    let empty: ReceiverRequest =
        serde_json::from_value(json!({"type": "STOP", "requestId": 3, "sessionId": ""})).unwrap();
    match empty {
        ReceiverRequest::Stop(r) => {
            assert_eq!(r.request_id, 3);
            assert_eq!(r.session_id.as_deref(), Some(""));
        }
        _ => panic!("expected STOP"),
    }

    let null: ReceiverRequest =
        serde_json::from_value(json!({"type": "STOP", "requestId": 4, "sessionId": null})).unwrap();
    match null {
        ReceiverRequest::Stop(r) => {
            assert_eq!(r.request_id, 4);
            assert_eq!(r.session_id, None);
        }
        _ => panic!("expected STOP"),
    }
}

#[test]
fn launch_resolves_nested_credentials() {
    let req: LaunchRequest = serde_json::from_value(json!({
        "requestId": 1,
        "appId": "95370A1C",
        "appParams": {"launchCheckerParams": {"credentialsData": {
            "credentials": "tok", "credentialsType": "svt"
        }}}
    }))
    .unwrap();
    let (creds, kind) = req.resolved_credentials();
    assert_eq!(creds.as_deref(), Some("tok"));
    assert_eq!(kind.as_deref(), Some("svt"));
}

#[test]
fn launch_top_level_credentials_take_precedence() {
    let req: LaunchRequest = serde_json::from_value(json!({
        "requestId": 1, "appId": "X", "credentials": "top",
        "appParams": {"launchCheckerParams": {"credentialsData": {"credentials": "nested"}}}
    }))
    .unwrap();
    assert_eq!(req.resolved_credentials().0.as_deref(), Some("top"));
}

#[test]
fn set_volume_applies_only_provided_fields() {
    let req: SetVolumeRequest = serde_json::from_value(
        json!({"type": "SET_VOLUME", "requestId": 2, "volume": {"muted": true}}),
    )
    .unwrap();
    let mut volume = Volume {
        level: 0.8,
        muted: false,
        control_type: Some("attenuation".into()),
        step_interval: Some(0.05),
    };
    volume.apply_update(&req.volume);
    // Only `muted` changed; level and control_type preserved.
    assert!(volume.muted);
    assert_eq!(volume.level, 0.8);
    assert_eq!(volume.control_type.as_deref(), Some("attenuation"));
    // Presence tracking: omitted fields are Missing, provided ones are Set.
    assert!(!req.volume.level.is_set());
    assert!(req.volume.muted.is_set());
}

#[test]
fn set_volume_rejects_explicit_null_for_non_nullable_field() {
    // An explicit `null` for a non-nullable field is a malformed update, not
    // an omission: it must fail to parse rather than be silently ignored.
    let result: Result<SetVolumeRequest, _> = serde_json::from_value(
        json!({"type": "SET_VOLUME", "requestId": 2, "volume": {"level": null}}),
    );
    assert!(result.is_err());
}

#[test]
fn receiver_status_serializes_camel_case() {
    let status = ReceiverStatus {
        applications: vec![],
        volume: Volume {
            level: 1.0,
            muted: false,
            control_type: Some("attenuation".into()),
            step_interval: Some(0.05),
        },
        is_active_input: Some(true),
        is_stand_by: Some(false),
    };
    let value = serde_json::to_value(ReceiverStatusResponse::new(9, status)).unwrap();
    assert_eq!(value["type"], "RECEIVER_STATUS");
    assert_eq!(value["requestId"], 9);
    assert_eq!(value["status"]["volume"]["controlType"], "attenuation");
    assert_eq!(value["status"]["isActiveInput"], true);
    assert_eq!(value["status"]["applications"], json!([]));
}

#[test]
fn application_status_omits_none_fields() {
    let app = ApplicationStatus {
        app_id: "A".into(),
        display_name: "SVT".into(),
        session_id: "s".into(),
        transport_id: "t".into(),
        status_text: "SVT".into(),
        namespaces: vec![CastNamespace {
            name: "urn:x".into(),
        }],
        is_idle_screen: false,
        app_type: Some("WEB".into()),
        icon_url: None,
        launched_from_cloud: Some(false),
        sender_connected: Some(true),
        universal_app_id: Some("A".into()),
    };
    let value = serde_json::to_value(&app).unwrap();
    let object = value.as_object().unwrap();
    assert!(!object.contains_key("iconUrl")); // None omitted
    assert_eq!(value["appId"], "A");
    assert_eq!(value["namespaces"][0]["name"], "urn:x");
    assert_eq!(value["senderConnected"], true);
}

#[test]
fn app_availability_marks_each_app_by_predicate() {
    let value = serde_json::to_value(AppAvailabilityResponse::new(
        3,
        &["A".into(), "B".into()],
        |id| id == "A",
    ))
    .unwrap();
    assert_eq!(value["type"], "GET_APP_AVAILABILITY");
    assert_eq!(value["availability"]["A"], "APP_AVAILABLE");
    assert_eq!(value["availability"]["B"], "APP_UNAVAILABLE");
}

#[test]
fn device_info_response_has_defaults_and_camel_case() {
    let value = serde_json::to_value(DeviceInfoResponse::new(
        4,
        "dev-id".into(),
        "Chromecast".into(),
        "Living Room".into(),
    ))
    .unwrap();
    assert_eq!(value["type"], "DEVICE_INFO");
    assert_eq!(value["deviceId"], "dev-id");
    assert_eq!(value["deviceCapabilities"], 4101);
    assert_eq!(value["deviceCapabilities"].as_i64().unwrap() & 0x40000, 0);
    assert_eq!(value["controlNotifications"], 1);

    let audio = serde_json::to_value(DeviceInfoResponse::with_video_support(
        5,
        "dev-id".into(),
        "Cast Audio".into(),
        "Kitchen".into(),
        false,
    ))
    .unwrap();
    assert_eq!(audio["deviceCapabilities"], 4100);
    assert_eq!(audio["deviceCapabilities"].as_i64().unwrap() & 0x40000, 0);
}

#[test]
fn setup_uses_snake_case_and_accepts_both_request_id_forms() {
    let a: SetupRequest = serde_json::from_value(json!({"requestId": 5})).unwrap();
    let b: SetupRequest = serde_json::from_value(json!({"request_id": 5})).unwrap();
    assert_eq!(a.request_id, 5);
    assert_eq!(b.request_id, 5);

    let value =
        serde_json::to_value(SetupResponse::ok(5, "Living Room".into(), "udn".into())).unwrap();
    assert_eq!(value["type"], "eureka_info");
    assert_eq!(value["response_code"], 200);
    assert_eq!(value["response_string"], "OK");
    assert_eq!(value["data"]["device_info"]["ssdp_udn"], "udn");
    assert_eq!(value["data"]["version"], 8);
}

#[test]
fn extract_request_id_handles_both_casings() {
    assert_eq!(extract_request_id(&json!({"requestId": 11})), 11);
    assert_eq!(extract_request_id(&json!({"request_id": 12})), 12);
    assert_eq!(extract_request_id(&Value::Null), 0);
}

#[test]
fn media_metadata_preserves_book_title_and_parses_set_playback_rate() {
    let meta: MediaMetadata =
        serde_json::from_value(json!({"metadataType": 3, "bookTitle": "Dune"})).unwrap();
    assert_eq!(meta.book_title.as_deref(), Some("Dune"));

    let req: MediaRequest = serde_json::from_value(json!({
        "type": "SET_PLAYBACK_RATE",
        "requestId": 77,
        "mediaSessionId": 1,
        "playbackRate": 1.25
    }))
    .unwrap();
    assert_eq!(req.request_id(), 77);
    match req {
        MediaRequest::SetPlaybackRate(r) => {
            assert_eq!(r.media_session_id, Some(1));
            assert_eq!(r.playback_rate, 1.25);
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn media_metadata_music_track_round_trips_camel_case() {
    let input = json!({
        "metadataType": 3,
        "title": "Blue in Green",
        "artist": "Miles Davis",
        "albumArtist": "Miles Davis",
        "albumName": "Kind of Blue",
        "composer": "Bill Evans",
        "trackNumber": 3,
        "discNumber": 1,
        "releaseDate": "1959-08-17"
    });
    let parsed: MediaMetadata = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(parsed.metadata_type, 3);
    assert_eq!(parsed.title.as_deref(), Some("Blue in Green"));
    assert_eq!(parsed.artist.as_deref(), Some("Miles Davis"));
    assert_eq!(parsed.album_artist.as_deref(), Some("Miles Davis"));
    assert_eq!(parsed.album_name.as_deref(), Some("Kind of Blue"));
    assert_eq!(parsed.composer.as_deref(), Some("Bill Evans"));
    assert_eq!(parsed.track_number, Some(3));
    assert_eq!(parsed.disc_number, Some(1));
    assert_eq!(parsed.release_date.as_deref(), Some("1959-08-17"));

    let serialized = serde_json::to_value(&parsed).unwrap();
    assert_eq!(serialized, input);

    let default_meta = serde_json::to_value(MediaMetadata::default()).unwrap();
    let obj = default_meta.as_object().unwrap();
    for key in [
        "artist",
        "albumArtist",
        "albumName",
        "composer",
        "trackNumber",
        "discNumber",
        "releaseDate",
    ] {
        assert!(!obj.contains_key(key), "None field {key} must be omitted");
    }
}

#[test]
fn set_playback_rate_accepts_missing_media_session_id() {
    let req: MediaRequest = serde_json::from_value(json!({
        "type": "SET_PLAYBACK_RATE",
        "requestId": 11,
        "playbackRate": 1.5
    }))
    .unwrap();
    match req {
        MediaRequest::SetPlaybackRate(r) => {
            assert_eq!(r.request_id, 11);
            assert_eq!(r.media_session_id, None);
            assert_eq!(r.playback_rate, 1.5);
        }
        _ => panic!("expected SET_PLAYBACK_RATE"),
    }
}
