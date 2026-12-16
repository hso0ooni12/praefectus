//! Read-only remoteAXService subscription. Wire format and attribute numbers from
//! Derrors/iphone-control (ictl-ax, MIT); independent push-only implementation.

use std::time::{Duration, Instant};

use plist::Value;
use plist_macro::plist;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use super::Wire;

#[cfg(test)]
mod tests;
mod tree;

#[derive(Clone, serde::Serialize)]
pub(super) struct Control {
    pub label: String,
    pub role: String,
    #[serde(skip)]
    pub aspect: f64,
    pub x: f64,
    pub y: f64,
}

type Updates = watch::Sender<Option<(Instant, Vec<Control>)>>;
const MAGIC: u32 = 0x1f3d5b79;
const MAX_FRAME: usize = 4 << 20;
const RETRY: Duration = Duration::from_millis(250);

pub(super) async fn listen(mut connect: impl AsyncFnMut() -> Option<Wire>, tx: Updates) {
    tokio::select! {
        biased;
        _ = tx.closed() => (),
        _ = async {
            let mut delay = RETRY;
            loop {
                if let Ok(Some(mut stream)) = tokio::time::timeout(Duration::from_secs(2), connect()).await {
                    subscribe(&mut stream, &tx, &mut delay).await;
                    tx.send_replace(None);
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(8));
            }
        } => (),
    }
}

async fn subscribe(stream: &mut Wire, tx: &Updates, delay: &mut Duration) -> Option<()> {
    let capabilities = archive(plist!(array ["$null",
        {"$class": uid(2), "NS.keys": [uid(3), uid(4)], "NS.objects": [uid(5), uid(6)]},
        {"$classname": "NSDictionary", "$classes": ["NSDictionary", "NSObject"]},
        "com.apple.private.DTXBlockCompression", "com.apple.private.DTXConnection", 0, 1
    ]))?;
    send(
        stream,
        &invoke(1, "_notifyOfPublishedCapabilities:", &capabilities)?,
    )
    .await?;
    send(stream, &invoke(2, "deviceAPIVersion", &[])?).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let frame = tokio::time::timeout_at(deadline, receive(stream))
            .await
            .ok()??;
        if frame.id == 2 && frame.conversation == 1 && frame.kind == 3 {
            break;
        }
    }
    send(
        stream,
        &invoke(3, "clientNeedsAccessibility:", &scalar(true.into())?)?,
    )
    .await?;
    let mut first = Some(tokio::time::Instant::now() + Duration::from_secs(5));
    loop {
        let frame = match first {
            Some(deadline) => tokio::time::timeout_at(deadline, receive(stream))
                .await
                .ok()??,
            None => receive(stream).await?,
        };
        if frame.push {
            let at = Instant::now();
            let controls = tree::decode(&frame.aux);
            if controls.is_some() {
                first = None;
                *delay = RETRY;
            }
            tx.send_replace(controls.map(|items| (at, items)));
        }
    }
}

fn uid(index: u64) -> Value {
    Value::Uid(plist::Uid::new(index))
}

fn archive(objects: Vec<Value>) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    plist!({"$archiver": "NSKeyedArchiver", "$version": 100000,
        "$top": {"root": uid(1)}, "$objects": objects})
    .to_writer_binary(&mut bytes)
    .ok()?;
    Some(bytes)
}

fn scalar(value: Value) -> Option<Vec<u8>> {
    archive(vec!["$null".into(), value])
}

fn invoke(id: u32, selector: &str, arg: &[u8]) -> Option<Vec<u8>> {
    let mut aux = Vec::new();
    if !arg.is_empty() {
        let len = arg.len() as u32;
        aux.extend(
            [496u32, 0, len + 12, 0, 10, 2, len]
                .map(u32::to_le_bytes)
                .as_flattened(),
        );
        aux.extend_from_slice(arg);
    }
    let header = [id, 0, 0, u32::from(selector == "deviceAPIVersion")];
    Some(message(header, 2, &aux, &scalar(selector.into())?))
}

fn message(
    [id, conversation, channel, reply]: [u32; 4],
    kind: u32,
    aux: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let size = (aux.len() + data.len()) as u32;
    let words = [
        MAGIC,
        32,
        1 << 16,
        size + 16,
        id,
        conversation,
        channel,
        reply,
        kind,
        aux.len() as u32,
        size,
        0,
    ];
    [words.map(u32::to_le_bytes).as_flattened(), aux, data].concat()
}

async fn send(stream: &mut Wire, bytes: &[u8]) -> Option<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    .ok()?
    .ok()
}

struct Frame {
    id: u32,
    conversation: u32,
    kind: u8,
    push: bool,
    aux: Vec<u8>,
}

async fn receive(stream: &mut Wire) -> Option<Frame> {
    let mut body = Vec::new();
    let mut first = None;
    for index in 0..128 {
        let mut header = [0u32; 8];
        for word in &mut header {
            *word = stream.read_u32_le().await.ok()?;
        }
        let [MAGIC, 32, fragments, len, id, conversation, channel, reply] = header else {
            return None;
        };
        let count = fragments >> 16;
        let key = (count, id, conversation, channel, reply);
        if fragments & 0xffff != index || count == 0 || *first.get_or_insert(key) != key {
            return None;
        }
        // Fragment zero of a multi-fragment message announces the size but has no body.
        if index == 0 && count > 1 {
            continue;
        }
        let start = body.len();
        let end = start.checked_add(len as usize)?;
        if end > MAX_FRAME {
            return None;
        }
        body.resize(end, 0);
        stream.read_exact(&mut body[start..]).await.ok()?;
        if index + 1 != count {
            continue;
        }

        let kind = *body.first()?;
        let aux_len = u32::from_le_bytes(body.get(4..8)?.try_into().ok()?) as usize;
        let total = u32::from_le_bytes(body.get(8..12)?.try_into().ok()?) as usize;
        let payload = body.get(16..)?;
        if payload.len() != total {
            return None;
        }
        let (aux, data) = payload.split_at_checked(aux_len)?;
        let selector = if kind == 2 {
            tree::selector(data)?
        } else {
            String::new()
        };
        if reply != 0 {
            let header = [id, conversation.checked_add(1)?, channel, 0];
            let response = if selector == "hostAPIVersion" {
                message(header, 3, &[], &scalar(7.into())?)
            } else {
                message(header, 0, &[], &[])
            };
            send(stream, &response).await?;
        }
        let push = selector == "processDataFromRemoteDevice:";
        return Some(Frame {
            id,
            conversation,
            kind,
            push,
            aux: if push { aux.to_vec() } else { vec![] },
        });
    }
    None
}
