use super::*;

fn push(change: impl FnOnce(&mut [Value])) -> Vec<u8> {
    let mut table = plist!(array ["$null",
        {"$class": uid(2), "associatedRequestType": 11, "resultData": uid(3)},
        {"$classname": "AXPTranslatorResponse"},
        {"NS.keys": [uid(4)], "NS.objects": [uid(5)]}, "treeDump",
        {"NS.objects": [uid(6), uid(7), uid(8)]},
        {"$class": uid(2), "associatedRequestType": 4, "resultData": uid(9)},
        {"$class": uid(2), "associatedRequestType": 5, "associatedTranslationObject": uid(9), "resultData": uid(12)},
        {"$class": uid(2), "associatedRequestType": 5, "associatedTranslationObject": uid(10), "resultData": uid(15)},
        {"$class": uid(11), "pid": 42, "objectID": 1, "isApplicationElement": true},
        {"$class": uid(11), "pid": 42, "objectID": 2},
        {"$classname": "AXPTranslationObject"},
        {"NS.keys": [21, 8], "NS.objects": [uid(13), uid(14)]},
        {"NS.rectval": "{{0, 0}, {400, 800}}"},
        {"NS.objects": [uid(10), uid(9)]},
        {"NS.keys": [21, 33, 61, 27, 77, 53], "NS.objects": [uid(16), uid(17), uid(18), uid(19), uid(20), uid(21)]},
        {"NS.rectval": "{{80, 390}, {40, 20}}"}, "Go", 9, true, 1, "not a label"
    ]);
    change(&mut table);
    let arg = scalar(Value::Data(archive(table).unwrap())).unwrap();
    invoke(9, "processDataFromRemoteDevice:", &arg).unwrap()
}

async fn handshake(peer: &mut Wire) {
    assert_eq!(receive(peer).await.unwrap().id, 1);
    let mut ask = invoke(4, "hostAPIVersion", &[]).unwrap();
    ask[28] = 1;
    send(peer, &ask).await.unwrap();
    assert_eq!(receive(peer).await.unwrap().id, 2);
    let response = receive(peer).await.unwrap();
    assert_eq!((response.id, response.kind), (4, 3));
    send(
        peer,
        &message([2, 1, 0, 0], 3, &[], &scalar(7.into()).unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(receive(peer).await.unwrap().id, 3);
}

#[tokio::test]
async fn subscription_handles_version_fragmented_push_and_invalid_update() {
    let (client, peer) = tokio::io::duplex(16384);
    let mut client = Some(Box::new(client) as Wire);
    let mut peer: Wire = Box::new(peer);
    let (tx, mut rx) = watch::channel(Update::Waiting(AxStatus::Pending));
    let task = tokio::spawn(listen(async move || client.take(), tx));
    tokio::time::timeout(Duration::from_secs(3), async {
        handshake(&mut peer).await;
        rx.borrow_and_update();
        let mut packet = push(|_| {});
        packet[10] = 2;
        packet[28] = 1;
        send(&mut peer, &packet[..32]).await.unwrap();
        packet[8] = 1;
        send(&mut peer, &packet).await.unwrap();
        assert_eq!(receive(&mut peer).await.unwrap().kind, 0);
        rx.changed().await.unwrap();
        {
            let snapshot = rx.borrow();
            let Update::Snapshot(_, items) = &*snapshot else {
                panic!("missing snapshot")
            };
            assert_eq!(items.len(), 1);
            assert_eq!((items[0].x, items[0].y), (0.25, 0.5));
            assert_eq!(items[0].label, "Go");
            assert_eq!(items[0].role, "button");
        }
        send(
            &mut peer,
            &push(|a| a[13] = plist!({"NS.rectval": "{{0,0},{0,0}}"})),
        )
        .await
        .unwrap();
        rx.changed().await.unwrap();
        assert!(matches!(
            &*rx.borrow(),
            Update::Waiting(AxStatus::NoControls)
        ));
        drop(rx);
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reconnects_after_failed_connect_silent_subscription_and_eof() {
    let (tx, mut rx) = watch::channel(Update::Waiting(AxStatus::Pending));
    let (peers, mut incoming) = tokio::sync::mpsc::channel(1);
    let mut fail = true;
    let task = tokio::spawn(listen(
        async move || {
            if std::mem::take(&mut fail) {
                return None;
            }
            let (client, peer) = tokio::io::duplex(16384);
            peers.send(Box::new(peer) as Wire).await.unwrap();
            Some(Box::new(client) as Wire)
        },
        tx,
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut silent = incoming.recv().await.unwrap();
        handshake(&mut silent).await;
        assert_eq!(silent.read(&mut [0]).await.unwrap(), 0);
        for _ in 0..2 {
            let mut peer = incoming.recv().await.unwrap();
            handshake(&mut peer).await;
            rx.borrow_and_update();
            send(&mut peer, &push(|_| {})).await.unwrap();
            rx.wait_for(|update| matches!(update, Update::Snapshot(..)))
                .await
                .unwrap();
            drop(peer);
            rx.changed().await.unwrap();
            assert!(matches!(
                &*rx.borrow(),
                Update::Waiting(AxStatus::Disconnected)
            ));
        }
        drop(rx);
        task.await.unwrap();
        assert!(incoming.recv().await.is_none());
    })
    .await
    .unwrap();
}

#[test]
fn requires_one_foreground_root_and_rejects_conflicting_application_identity() {
    for id in [9, 10] {
        let packet = push(|a| {
            a[5] = plist!({"NS.objects": [uid(6), uid(7), uid(8), uid(21)]});
            a[21] = plist!({"associatedRequestType": 1, "resultData": uid(id)});
        });
        let len = u32::from_le_bytes(packet[36..40].try_into().unwrap()) as usize;
        assert_eq!(tree::decode(&packet[48..48 + len]).is_some(), id == 9);
    }
}

fn snapshot(at: Instant) -> Update {
    let packet = push(|_| {});
    let len = u32::from_le_bytes(packet[36..40].try_into().unwrap()) as usize;
    Update::Snapshot(at, tree::decode(&packet[48..48 + len]).unwrap())
}

#[tokio::test]
async fn slow_capture_renews_an_expiring_push_without_restarting_the_image() {
    let started = Instant::now() - Duration::from_secs(1);
    let (old, updates) =
        watch::channel(snapshot(Instant::now() - FRESH + Duration::from_millis(50)));
    let mut slot = Some(Subscription {
        started,
        cutoff: started,
        updates,
    });
    let (new, rx) = watch::channel(Update::Waiting(AxStatus::Pending));
    let frame = tokio::time::timeout(
        Duration::from_secs(2),
        Subscription::during(
            &mut slot,
            started - FRESH,
            || Subscription {
                started: Instant::now(),
                cutoff: Instant::now(),
                updates: rx.clone(),
            },
            async {
                old.closed().await;
                new.send_replace(snapshot(Instant::now()));
                42
            },
        ),
    )
    .await
    .unwrap();
    assert_eq!(frame, 42);
    let (controls, status) = slot.unwrap().sample(started, 0.5);
    assert_eq!(status, AxStatus::Ready);
    assert_eq!(controls.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn input_boundary_discards_even_a_late_push_and_does_not_wait_for_ax() {
    let changed = Instant::now() - Duration::from_millis(100);
    let (old, updates) = watch::channel(snapshot(Instant::now()));
    let mut slot = Some(Subscription {
        started: changed - FRESH,
        cutoff: changed - FRESH,
        updates,
    });
    let (_new, rx) = watch::channel(Update::Waiting(AxStatus::Pending));
    Subscription::during(
        &mut slot,
        changed,
        || Subscription {
            started: Instant::now(),
            cutoff: Instant::now(),
            updates: rx.clone(),
        },
        async {},
    )
    .await;
    assert!(old.is_closed());
    assert_eq!(
        slot.unwrap().sample(changed, 0.5),
        (serde_json::Value::Null, AxStatus::Pending)
    );
}

#[test]
fn pending_sample_preserves_changed_capture_cutoff_for_identical_images() {
    let now = Instant::now();
    let started = now - Duration::from_secs(1);
    let capture_started = now - Duration::from_millis(50);
    let (tx, updates) = watch::channel(Update::Waiting(AxStatus::Pending));
    let mut ax = Subscription {
        started,
        cutoff: started,
        updates,
    };
    assert_eq!(
        ax.sample(capture_started, 0.5),
        (serde_json::Value::Null, AxStatus::Pending)
    );
    tx.send_replace(snapshot(now - Duration::from_millis(100)));
    assert_eq!(
        ax.sample(started, 0.5),
        (serde_json::Value::Null, AxStatus::Stale)
    );
    tx.send_replace(snapshot(now));
    let (controls, status) = ax.sample(started, 0.5);
    assert_eq!(status, AxStatus::Ready);
    assert_eq!(controls.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn changed_previews_keep_ax_alive_until_a_new_enough_push_arrives() {
    let changed = Instant::now() - Duration::from_secs(1);
    let started = changed + Duration::from_millis(1);
    let (tx, updates) = watch::channel(snapshot(Instant::now()));
    let mut slot = Some(Subscription {
        started,
        cutoff: started,
        updates,
    });
    let mut capture_started = Instant::now();
    for _ in 0..3 {
        // Each changed cached preview returns without waiting for another AX push.
        capture_started = Instant::now();
        Subscription::during(
            &mut slot,
            changed,
            || panic!("a healthy subscription must not reconnect for a changed preview"),
            async {},
        )
        .await;
        assert_eq!(
            super::super::sample_controls(&mut slot, capture_started, 0.5),
            (serde_json::Value::Null, AxStatus::Stale)
        );
        assert!(!tx.is_closed(), "a rejected sample must not close AX");
    }
    // Identical subsequent pixels must not lower the latest capture cutoff.
    tx.send_replace(snapshot(capture_started));
    assert_eq!(
        super::super::sample_controls(&mut slot, changed, 0.5),
        (serde_json::Value::Null, AxStatus::Stale)
    );
    tx.send_replace(snapshot(capture_started + Duration::from_nanos(1)));
    let (controls, status) = super::super::sample_controls(&mut slot, changed, 0.5);
    assert_eq!(status, AxStatus::Ready);
    assert_eq!(controls.as_array().unwrap().len(), 1);
    // A different panel still invalidates the subscription.
    assert_eq!(
        super::super::sample_controls(&mut slot, changed, 2.0),
        (serde_json::Value::Null, AxStatus::GeometryMismatch)
    );
    assert!(tx.is_closed());
}

#[test]
fn status_is_content_free_and_never_returns_controls_outside_frame_bounds() {
    let at = Instant::now();
    let started = at - Duration::from_secs(1);
    let (tx, updates) = watch::channel(snapshot(at));
    let mut ax = Subscription {
        started,
        cutoff: started,
        updates,
    };
    let null = serde_json::Value::Null;
    assert_eq!(
        ax.sample(started, 2.0),
        (null.clone(), AxStatus::GeometryMismatch)
    );
    assert_eq!(
        serde_json::to_string(&ax.sample(started, 0.5).1).unwrap(),
        "\"ready\""
    );
    tx.send_replace(snapshot(at - FRESH));
    assert_eq!(ax.sample(started, 0.5), (null.clone(), AxStatus::Stale));
    tx.send_replace(snapshot(at));
    assert_eq!(ax.sample(at, 0.5), (null.clone(), AxStatus::Stale));
    drop(tx);
    assert_eq!(ax.sample(at, 0.5), (null, AxStatus::Disconnected));
}

#[test]
fn omits_secure_disabled_remote_unlabelled_and_offscreen_targets() {
    for (index, value) in [
        (
            1,
            plist!({"$class": uid(2), "associatedRequestType": 2, "resultData": uid(3)}),
        ),
        (
            6,
            plist!({"associatedRequestType": 1, "resultData": uid(9)}),
        ),
        (5, plist!({"NS.objects": []})),
        (13, plist!({"NS.rectval": "{{1,0},{400,800}}"})),
        (16, plist!({"NS.rectval": "{{NaN,0},{40,20}}"})),
        (18, 50.into()),
        (19, false.into()),
        (20, (1_u64 << 34).into()),
        (17, "".into()),
        (16, plist!({"NS.rectval": "{{380,390},{40,20}}"})),
        (10, plist!({"$class": uid(11), "pid": 43, "objectID": 2})),
    ] {
        let packet = push(|a| a[index] = value);
        let len = u32::from_le_bytes(packet[36..40].try_into().unwrap()) as usize;
        assert!(
            tree::decode(&packet[48..48 + len]).is_none(),
            "index {index}"
        );
    }
}

#[test]
fn keeps_multiline_reading_labels_separate_from_buttons() {
    for (kind, role) in [(1, "text"), (75, "cell")] {
        let packet = push(|a| {
            a[17] = format!("Subject\n{}", "preview ".repeat(40)).into();
            a[18] = Value::from(kind as u64);
            a[20] = (1_u64 << 6).into();
        });
        let len = u32::from_le_bytes(packet[36..40].try_into().unwrap()) as usize;
        let items = tree::decode(&packet[48..48 + len]).unwrap();
        assert_eq!(items[0].role, role);
        assert!(items[0].label.starts_with("Subject preview"));
        assert!(items[0].label.len() > 256);
    }
}

#[tokio::test]
async fn oversized_frame_is_rejected_before_reading_body() {
    let (client, mut peer) = tokio::io::duplex(64);
    let mut client: Wire = Box::new(client);
    let mut packet = message([1, 0, 0, 0], 2, &[], &[]);
    packet[12..16].copy_from_slice(&((MAX_FRAME + 1) as u32).to_le_bytes());
    peer.write_all(&packet[..32]).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), receive(&mut client))
            .await
            .unwrap()
            .is_none()
    );
}
