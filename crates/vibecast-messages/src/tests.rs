//! Parsing and serialization parity tests for the Cast JSON models.

use serde_json::{json, Value};

use crate::*;

#[test]
fn parses_connect_via_discriminated_union() {
    let msg: ConnectionMessage = serde_json::from_value(json!({
        "type": "CONNECT", "connType": "strong", "senderInfo": {"platform": "4"}
    }))
    .unwrap();
    assert!(matches!(msg, ConnectionMessage::Connect));

    let msg: ConnectionMessage =
        serde_json::from_value(json!({"type": "CLOSE", "reasonCode": "5"})).unwrap();
    assert!(matches!(msg, ConnectionMessage::Close));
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
    let req: SetVolumeRequest =
        serde_json::from_value(json!({"type": "SET_VOLUME", "requestId": 2, "volume": {
            "muted": true, "controlType": "fixed", "stepInterval": 1.0
        }}))
        .unwrap();
    let mut volume = Volume {
        level: 0.8,
        muted: false,
        control_type: Some("attenuation".into()),
        step_interval: Some(0.05),
    };
    volume.apply_update(&req.volume);
    // Only `muted` changed: `level` was omitted, and a sender cannot set the
    // receiver-owned control type and step interval.
    assert!(volume.muted);
    assert_eq!(volume.level, 0.8);
    assert_eq!(volume.control_type.as_deref(), Some("attenuation"));
    assert_eq!(volume.step_interval, Some(0.05));
}

#[test]
fn set_volume_treats_null_as_omitted() {
    let req: SetVolumeRequest = serde_json::from_value(
        json!({"type": "SET_VOLUME", "requestId": 2, "volume": {"level": null, "muted": true}}),
    )
    .unwrap();
    assert_eq!(req.volume.level, None);
    assert_eq!(req.volume.muted, Some(true));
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
    assert_eq!(value["responseType"], "GET_APP_AVAILABILITY");
    assert_eq!(value["availability"]["A"], "APP_AVAILABLE");
    assert_eq!(value["availability"]["B"], "APP_UNAVAILABLE");
}

#[test]
fn device_info_response_has_defaults_and_camel_case() {
    let value = serde_json::to_value(DeviceInfoResponse::with_video_support(
        4,
        "dev-id".into(),
        "Chromecast".into(),
        "Living Room".into(),
        true,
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
fn setup_answers_only_eureka_info_and_uses_snake_case() {
    // A sender may send both spellings of the id.
    let request = json!({"type": "eureka_info", "requestId": 5, "request_id": 5});
    assert!(serde_json::from_value::<SetupRequest>(request).is_ok());
    let other = json!({"type": "set_eureka_info", "request_id": 5});
    assert!(serde_json::from_value::<SetupRequest>(other).is_err());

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
    let meta: MediaMetadata = serde_json::from_value(json!({
        "metadataType": 5,
        "bookTitle": "Dune",
        "chapterTitle": "Chapter 1"
    }))
    .unwrap();
    assert_eq!(meta.metadata_type, 5);
    assert_eq!(meta.book_title.as_deref(), Some("Dune"));
    assert_eq!(meta.chapter_title.as_deref(), Some("Chapter 1"));

    let queued: LoadRequest = serde_json::from_value(json!({
        "requestId": 78,
        "autoplay": true,
        "currentTime": 26.206,
        "queueData": {
            "items": [{
                "autoplay": true,
                "media": {
                    "contentId": "https://books.example/public/session/s1/track/1",
                    "contentType": "audio/mp4",
                    "duration": null,
                    "metadata": {
                        "metadataType": 5,
                        "title": "Dune",
                        "chapterTitle": "Chapter 1.m4b"
                    },
                    "streamType": "BUFFERED"
                },
                "playbackDuration": 17546.186
            }],
            "startIndex": 0,
            "startTime": 26.206
        }
    }))
    .unwrap();
    assert_eq!(queued.media.duration, Some(17546.186));
    assert_eq!(queued.current_time, 26.206);
    assert_eq!(
        queued
            .media
            .metadata
            .as_ref()
            .and_then(|m| m.chapter_title.as_deref()),
        Some("Chapter 1.m4b")
    );

    // Explicit media.duration takes precedence over queue item playbackDuration.
    let explicit: LoadRequest = serde_json::from_value(json!({
        "requestId": 79,
        "queueData": {
            "items": [{
                "media": {
                    "contentId": "https://books.example/track/1",
                    "duration": 120.0
                },
                "playbackDuration": 999.0
            }]
        }
    }))
    .unwrap();
    assert_eq!(explicit.media.duration, Some(120.0));

    // Non-positive playbackDuration values are ignored instead of yielding Some(0.0).
    for invalid_duration in [0.0, -5.0] {
        let filtered: LoadRequest = serde_json::from_value(json!({
            "requestId": 80,
            "queueData": {
                "items": [{
                    "media": {
                        "contentId": "https://books.example/track/1",
                        "duration": null
                    },
                    "playbackDuration": invalid_duration
                }]
            }
        }))
        .unwrap();
        assert_eq!(
            filtered.media.duration, None,
            "playbackDuration {invalid_duration} should not populate media.duration"
        );
    }

    let req: MediaRequest = serde_json::from_value(json!({
        "type": "SET_PLAYBACK_RATE",
        "requestId": 77,
        "mediaSessionId": 1,
        "playbackRate": 1.25
    }))
    .unwrap();
    match req {
        MediaRequest::SetPlaybackRate(r) => {
            assert_eq!(r.request_id, 77);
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
fn load_treats_null_optionals_as_omitted() {
    let request: MediaRequest = serde_json::from_value(json!({
        "type": "LOAD",
        "requestId": 1,
        "autoplay": null,
        "currentTime": null,
        "customData": null,
        "media": {
            "contentId": "x",
            "contentType": null,
            "streamType": null,
            "duration": null,
            "metadata": {"metadataType": null, "title": null, "images": null}
        }
    }))
    .unwrap();
    let MediaRequest::Load(inbound) = request else {
        panic!("expected LOAD");
    };
    let load = inbound.load;
    assert!(load.autoplay);
    assert_eq!(load.current_time, 0.0);
    assert_eq!(load.media.content_type, "");
    assert_eq!(load.media.stream_type, StreamType::Buffered);
    let metadata = load.media.metadata.unwrap();
    assert_eq!(metadata.metadata_type, 0);
    assert!(metadata.images.is_empty());
}

#[test]
fn load_accepts_a_content_url_without_content_id() {
    for media in [
        json!({"contentUrl": "https://x.test/a.mp3"}),
        json!({"contentId": null, "contentUrl": "https://x.test/a.mp3"}),
    ] {
        let load: LoadRequest =
            serde_json::from_value(json!({"requestId": 1, "media": media})).unwrap();
        assert_eq!(load.media.content_id, "");
        assert_eq!(
            load.media.content_url.as_deref(),
            Some("https://x.test/a.mp3")
        );
    }
}

#[test]
fn unlisted_stream_types_are_unspecified() {
    for (wire, expected) in [
        ("BUFFERED", StreamType::Buffered),
        ("LIVE", StreamType::Live),
        ("NONE", StreamType::None),
        ("OTHER", StreamType::None),
        ("SOMETHING_NEW", StreamType::None),
    ] {
        let parsed: StreamType = serde_json::from_value(json!(wire)).unwrap();
        assert_eq!(parsed, expected, "{wire}");
    }
    assert_eq!(serde_json::to_value(StreamType::None).unwrap(), "NONE");
}

#[test]
fn load_accepts_an_unlisted_media_category() {
    for (wire, expected) in [
        ("AUDIO", Some(MediaCategory::Audio)),
        ("SOMETHING_NEW", None),
    ] {
        let media: MediaInfo =
            serde_json::from_value(json!({"contentId": "a", "mediaCategory": wire})).unwrap();
        assert_eq!(media.media_category, expected, "{wire}");
    }
}

/// The LOAD that VLC builds by hand, with every value in the form VLC uses.
#[test]
fn load_from_vlc_parses() {
    let load = |autoplay: Value, track: &str, disc: &str| -> LoadRequest {
        let mut message = json!({
            "type": "LOAD",
            "requestId": 5,
            "media": {
                "contentId": "http://192.168.1.5:8010/stream",
                "streamType": "LIVE",
                "contentType": "audio/x-matroska",
                "metadata": {
                    "metadataType": 3,
                    "title": "Song",
                    "trackNumber": track,
                    "discNumber": disc,
                }
            }
        });
        message["autoplay"] = autoplay;
        serde_json::from_value(message).unwrap()
    };

    let request = load(json!("false"), "7", "");
    assert!(request.autoplay, "VLC never sends PLAY after a load");
    let metadata = request.media.metadata.unwrap();
    assert_eq!(metadata.track_number, Some(7));
    assert_eq!(metadata.disc_number, None);

    let queued: LoadRequest = serde_json::from_value(json!({
        "requestId": 6,
        "autoplay": null,
        "queueData": {"items": [{"autoplay": "false", "media": {"contentId": "a"}}]}
    }))
    .unwrap();
    assert!(queued.autoplay);

    let queued_false: LoadRequest = serde_json::from_value(json!({
        "requestId": 7,
        "autoplay": null,
        "queueData": {"items": [{"autoplay": false, "media": {"contentId": "a"}}]}
    }))
    .unwrap();
    assert!(!queued_false.autoplay);

    assert!(load(json!(null), "", "").autoplay);
    assert!(!load(json!(false), "", "").autoplay);
}

#[test]
fn unusable_metadata_numbers_are_dropped() {
    let metadata: MediaMetadata = serde_json::from_value(json!({
        "metadataType": 1000,
        "season": -1,
        "episode": 4,
        "images": [{"url": "https://x.test/a.png", "width": 1.5, "height": 10}],
    }))
    .unwrap();
    assert_eq!(metadata.metadata_type, 0);
    assert_eq!(metadata.season, None);
    assert_eq!(metadata.episode, Some(4));
    assert_eq!(metadata.images[0].width, None);
    assert_eq!(metadata.images[0].height, Some(10));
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
