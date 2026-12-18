//! Live frames. Strict actions always check a fresh CoreDevice screenshot.
use idevice::core_device::{HevcDepacketizer, RtpPacket};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Picture {
    parts: HevcDepacketizer,
    next: Option<(u32, u16)>,
    timestamp: Option<u32>,
    started: Option<Instant>,
    size: usize,
    bytes: Vec<u8>,
}

impl Picture {
    fn push(
        &mut self,
        packet: &RtpPacket<'_>,
        arrived: Instant,
    ) -> Result<Option<(Vec<u8>, Instant)>, ()> {
        let seq = packet.sequence_number;
        self.size += packet.payload.len();
        if self.size > 4 * 1024 * 1024
            || packet.payload.len() < 2
            || self
                .next
                .is_some_and(|expected| expected != (packet.ssrc, seq))
            || self.timestamp.is_some_and(|ts| ts != packet.timestamp)
        {
            *self = Self::default();
            return Err(());
        }
        let started = *self.started.get_or_insert(arrived);
        self.timestamp = Some(packet.timestamp);
        self.next = Some((packet.ssrc, seq.wrapping_add(1)));
        self.parts.push(seq, packet.timestamp, packet.payload);
        self.bytes.extend(self.parts.take_output());
        if !packet.marker {
            return Ok(None);
        }
        self.size = 0;
        self.timestamp = None;
        self.started = None;
        Ok(Some((std::mem::take(&mut self.bytes), started)))
    }
}

fn fresh(frame: Instant, changed: Instant, now: Instant) -> bool {
    frame > changed && now.duration_since(frame) < Duration::from_millis(200)
}

#[cfg(any(target_os = "ios", target_os = "visionos"))]
pub(super) use apple::Frames;

#[cfg(any(target_os = "ios", target_os = "visionos"))]
mod apple {
    use super::*;
    use idevice::core_device::{build_frame_ack, build_keyframe_request, build_rctl, is_rtcp};
    use idevice::tcp::{adapter::UdpDatagram, handle::UdpSocketHandle};
    use std::{
        ffi::c_void,
        sync::{Arc, Mutex},
    };

    unsafe extern "C" {
        fn pf_video_new() -> *mut c_void;
        fn pf_video_mapping(decoder: *mut c_void, width: u32, height: u32) -> i32;
        fn pf_video_align(decoder: *mut c_void, bytes: *const u8, length: usize) -> i32;
        fn pf_video_free(decoder: *mut c_void);
        fn pf_video_push(decoder: *mut c_void, bytes: *const u8, len: usize);
        fn pf_video_jpeg(decoder: *mut c_void, len: *mut usize, width: u32, height: u32)
        -> *mut u8;
    }

    struct Decoder(*mut c_void, Instant);
    // The decoder has a single owner and all access is serialized by Frames.
    unsafe impl Send for Decoder {}
    impl Drop for Decoder {
        fn drop(&mut self) {
            unsafe { pf_video_free(self.0) }
        }
    }

    #[derive(Clone, Default)]
    pub(crate) struct Frames(Arc<Mutex<Option<Decoder>>>);

    impl Frames {
        pub(crate) fn mapping(&self, changed: Instant, width: u32, height: u32) -> Option<i32> {
            let slot = self.0.lock().ok()?;
            let d = slot.as_ref()?;
            if !fresh(d.1, changed, Instant::now()) {
                return None;
            }
            let value = unsafe { pf_video_mapping(d.0, width, height) };
            (value != 0).then_some(value)
        }

        pub(crate) fn align(&self, png: &[u8]) -> i32 {
            let Ok(slot) = self.0.lock() else { return 0 };
            let Some(d) = slot.as_ref() else { return 0 };
            if d.1.elapsed() >= Duration::from_millis(200) {
                return 0;
            }
            unsafe { pf_video_align(d.0, png.as_ptr(), png.len()) }
        }

        pub(crate) fn jpeg(&self, changed: Instant, width: u32, height: u32) -> Option<Vec<u8>> {
            let lock = self.0.lock().ok()?;
            let decoder = lock.as_ref()?;
            if !fresh(decoder.1, changed, Instant::now()) {
                return None;
            }
            let mut len = 0;
            // The bridge returns a caller-owned malloc buffer or null on geometry/decode failure.
            unsafe {
                let bytes = pf_video_jpeg(decoder.0, &mut len, width, height);
                if bytes.is_null() {
                    return None;
                }
                let image = (len > 0 && len <= 16 * 1024 * 1024)
                    .then(|| std::slice::from_raw_parts(bytes, len).to_vec());
                libc::free(bytes.cast());
                image
            }
        }

        pub(crate) async fn receive(&self, socket: &UdpSocketHandle, mut datagram: UdpDatagram) {
            let mut picture = Picture::default();
            let start = Instant::now();
            let mut arrived = start;
            let mut last_report = start;
            let mut first = None;
            let mut count = 0u16;
            let mut fir = 0u8;
            let mut last_request = None::<Instant>;
            loop {
                if !is_rtcp(&datagram.data)
                    && let Some(packet) = RtpPacket::parse(&datagram.data)
                    && packet.payload_type == 100
                {
                    let port = datagram.source_port;
                    let seq = packet.sequence_number;
                    let base = *first.get_or_insert(seq);
                    match picture.push(&packet, arrived) {
                        Ok(Some((bytes, arrived))) => {
                            if let Ok(mut slot) = self.0.lock() {
                                let decoder = slot.get_or_insert_with(|| {
                                    Decoder(unsafe { pf_video_new() }, arrived)
                                });
                                if !decoder.0.is_null() {
                                    // Decode stale pictures for reference continuity; jpeg rejects
                                    // them using the first packet's arrival, not completion time.
                                    decoder.1 = arrived;
                                    unsafe {
                                        pf_video_push(decoder.0, bytes.as_ptr(), bytes.len())
                                    };
                                }
                            }
                            count = count.wrapping_add(1);
                            let _ = socket
                                .send_to(port, build_frame_ack(1, packet.timestamp))
                                .await;
                        }
                        Err(()) => {
                            if let Ok(mut slot) = self.0.lock() {
                                *slot = None;
                            }
                            if last_request
                                .is_none_or(|at| at.elapsed() >= Duration::from_millis(300))
                            {
                                last_request = Some(Instant::now());
                                fir = fir.wrapping_add(1);
                                let _ = socket
                                    .send_to(
                                        port,
                                        build_keyframe_request(
                                            1,
                                            "praefectus",
                                            packet.ssrc,
                                            &[],
                                            fir,
                                        ),
                                    )
                                    .await;
                            }
                        }
                        Ok(None) => {}
                    }
                    if last_report.elapsed() >= Duration::from_millis(50) {
                        last_report = Instant::now();
                        let report = build_rctl(
                            1,
                            start.elapsed().as_millis() as u16,
                            count,
                            seq.wrapping_sub(base),
                        );
                        let _ = socket.send_to(port, report).await;
                    }
                }
                let Ok(next) = socket.recv().await else {
                    return;
                };
                arrived = Instant::now();
                datagram = next;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_pictures_survive_wrap_and_loss() {
        let now = Instant::now();
        let mut picture = Picture::default();
        let mut packet =
            RtpPacket::parse(&[128, 100, 255, 255, 0, 0, 0, 1, 0, 0, 0, 2, 64, 1, 9]).unwrap();
        assert_eq!(picture.push(&packet, now), Ok(None));
        packet.sequence_number = 0;
        packet.marker = true;
        assert!(
            picture
                .push(&packet, now)
                .unwrap()
                .unwrap()
                .0
                .ends_with(&[64, 1, 9])
        );
        packet.sequence_number = 2;
        assert!(picture.push(&packet, now).is_err());
        packet.marker = false;
        assert_eq!(picture.push(&packet, now), Ok(None));
        packet.timestamp += 1;
        packet.sequence_number += 1;
        assert!(picture.push(&packet, now).is_err());
    }

    #[test]
    fn partial_picture_cannot_become_fresh_by_completing_after_input() {
        let changed = Instant::now();
        let completed = changed + Duration::from_millis(10);
        let mut picture = Picture::default();
        let mut packet =
            RtpPacket::parse(&[128, 100, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 64, 1, 9]).unwrap();
        for started in [changed - Duration::from_millis(1), changed] {
            assert_eq!(picture.push(&packet, started), Ok(None));
            packet.sequence_number += 1;
            packet.marker = true;
            let (bytes, arrived) = picture.push(&packet, completed).unwrap().unwrap();
            assert!(!bytes.is_empty());
            assert!(!fresh(arrived, changed, completed));
            packet.sequence_number += 1;
            packet.timestamp += 1;
            packet.marker = false;
        }
        let started = changed + Duration::from_millis(1);
        assert_eq!(picture.push(&packet, started), Ok(None));
        packet.sequence_number += 1;
        packet.marker = true;
        let (_, arrived) = picture.push(&packet, completed).unwrap().unwrap();
        assert!(fresh(arrived, changed, completed));
    }

    #[test]
    fn partial_picture_expires_without_poisoning_next_picture() {
        let changed = Instant::now();
        let started = changed + Duration::from_millis(1);
        let completed = started + Duration::from_millis(200);
        let mut picture = Picture::default();
        let mut packet =
            RtpPacket::parse(&[128, 100, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 64, 1, 9]).unwrap();
        assert_eq!(picture.push(&packet, started), Ok(None));
        packet.sequence_number += 1;
        packet.marker = true;
        let (_, arrived) = picture.push(&packet, completed).unwrap().unwrap();
        assert!(!fresh(arrived, changed, completed));

        packet.sequence_number += 1;
        packet.timestamp += 1;
        let (_, arrived) = picture.push(&packet, completed).unwrap().unwrap();
        assert!(fresh(arrived, changed, completed));

        packet.sequence_number += 1;
        packet.marker = false;
        assert_eq!(picture.push(&packet, started), Ok(None));
        packet.sequence_number += 2;
        packet.marker = true;
        assert!(picture.push(&packet, completed).is_err());
        packet.sequence_number += 1;
        packet.timestamp += 1;
        let (bytes, arrived) = picture.push(&packet, completed).unwrap().unwrap();
        assert_eq!(bytes, [0, 0, 0, 1, 64, 1, 9]);
        assert!(fresh(arrived, changed, completed));
    }

    #[test]
    fn frames_must_postdate_input_and_expire() {
        let now = Instant::now();
        let frame = now - Duration::from_millis(100);
        assert!(fresh(frame, frame - Duration::from_millis(1), now));
        assert!(!fresh(frame, frame, now));
        assert!(!fresh(
            frame,
            frame - Duration::from_millis(1),
            now + Duration::from_millis(100)
        ));
    }
}
