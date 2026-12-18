use super::{
    CancellationToken, CoreDeviceServiceClient, Device, Duration, IphoneExecutor, ProtocolError,
    RsdProvider,
};
use plist::Value;
use serde_json::{Value as Json, json};

const FEATURE: &str = "com.apple.coredevice.feature.getdisplayinfo";

impl IphoneExecutor {
    /// Read integrated screenshot/video routes. Unsupported or incomplete inventories yield `[]`.
    pub fn integrated_displays(
        &self,
        cancellation: &CancellationToken,
        deadline: i64,
    ) -> Result<Json, ProtocolError> {
        // CoreDevice can trace the entire reply on a rejected action.
        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            self.run(cancellation, deadline, async |device| {
                let routes = tokio::time::timeout(Duration::from_secs(1), discover(device))
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                Ok(Json::Array(routes))
            })
        })
    }
}

#[cfg(any(target_os = "ios", target_os = "visionos"))]
pub(super) async fn live_geometry_matches(device: &mut Device, width: i64, height: i64) -> bool {
    if device.display.is_none() || device.media.is_none() {
        return false;
    }
    let Ok(Some(routes)) = tokio::time::timeout(Duration::from_millis(500), discover(device)).await
    else {
        return false;
    };
    let Some((id, video)) = &device.display else {
        return false;
    };
    routes
        .iter()
        .any(|route| matches_panel(route, id, *video, width, height))
        && device.media.as_ref().is_some_and(|media| {
            !media.video.is_finished()
                && media
                    .frames
                    .mapping(device.changed_at, width as u32, height as u32)
                    .is_some()
        })
}

#[cfg(any(test, target_os = "ios", target_os = "visionos"))]
fn matches_panel(route: &Json, id: &str, video: i64, width: i64, height: i64) -> bool {
    route["id"] == id && route["video"] == video && route["pixels"] == json!([width, height])
}

async fn discover(device: &mut Device) -> Option<Vec<Json>> {
    let mut services = device.rsd.services.values().filter(|service| {
        service
            .features
            .as_ref()
            .is_some_and(|features| features.iter().any(|f| f == FEATURE))
    });
    let port = services.next()?.port;
    if services.next().is_some() {
        return None;
    }
    let stream = device.adapter.connect_to_service_port(port).await.ok()?;
    let mut client = CoreDeviceServiceClient::new(stream).await.ok()?;
    let output = client
        .invoke_with_plist_action(
            FEATURE,
            plist::Dictionary::new(),
            "com.apple.coredevice.action.displayinfo",
        )
        .await
        .ok()?;
    normalize(&output)
}

fn size(value: &Value) -> Option<[u32; 2]> {
    fn dimension(value: &Value) -> Option<u32> {
        let n = value
            .as_real()
            .or_else(|| value.as_unsigned_integer().map(|v| v as f64))?;
        (n.fract() == 0.0 && (1.0..=65535.0).contains(&n)).then_some(n as u32)
    }
    let [width, height] = value.as_array()?.as_slice() else {
        return None;
    };
    Some([dimension(width)?, dimension(height)?])
}

fn normalize(output: &Value) -> Option<Vec<Json>> {
    let displays = output.as_dictionary()?.get("displays")?.as_array()?;
    if displays.len() > 16 {
        return None;
    }
    let mut routes = Vec::new();
    for display in displays {
        let d = display.as_dictionary()?;
        let kind = d.get("type")?;
        if kind.as_string() != Some("integrated")
            && !kind
                .as_dictionary()
                .is_some_and(|v| v.contains_key("integrated"))
        {
            continue;
        }
        let id = d.get("uniqueId")?.as_string()?;
        let video = u32::try_from(d.get("displayId")?.as_unsigned_integer()?).ok()?;
        // Never let a partial or ambiguous inventory pick a different panel by size.
        if id.trim().is_empty()
            || id.len() > 256
            || video == 0
            || routes
                .iter()
                .any(|r: &Json| r["id"] == id || r["video"] == video)
        {
            return None;
        }
        let native = size(d.get("nativeSize")?)?;
        let pixels = size(d.get("bounds")?.as_array()?.get(1)?)?;
        routes.push(json!({"id": id, "video": video, "native": native, "pixels": pixels}));
    }
    Some(routes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist_macro::plist;

    #[test]
    fn dynamic_input_requires_the_same_route_and_ordered_dimensions() {
        let route = json!({"id":"inner", "video":2, "pixels":[2007,2853]});
        assert!(matches_panel(&route, "inner", 2, 2007, 2853));
        assert!(!matches_panel(&route, "outer", 2, 2007, 2853));
        assert!(!matches_panel(&route, "inner", 1, 2007, 2853));
        assert!(!matches_panel(&route, "inner", 2, 2853, 2007));
    }

    #[test]
    fn keeps_integrated_routes_paired_and_omits_external_displays() {
        let output = plist!({"displays": [
            {"type": {"integrated": {}}, "uniqueId": "inner", "displayId": 17,
             "nativeSize": [800.0, 900.0], "bounds": [[0, 0], [750, 850]]},
            {"type": {"external": {}}},
            {"type": "integrated", "uniqueId": "outer", "displayId": 4,
             "nativeSize": [500, 900], "bounds": [[0, 0], [500, 900]]}
        ]});
        assert_eq!(
            Json::Array(normalize(&output).unwrap()),
            json!([
                {"id":"inner", "video":17, "native":[800,900], "pixels":[750,850]},
                {"id":"outer", "video":4, "native":[500,900], "pixels":[500,900]}
            ])
        );
    }

    #[test]
    fn rejects_missing_or_duplicate_routes_and_fractional_sizes() {
        let panel = plist!({"type":"integrated", "uniqueId":"panel", "displayId":7,
            "nativeSize":[500,900], "bounds":[[0,0],[500,900]]});
        let mut other = panel.clone();
        other
            .as_dictionary_mut()
            .unwrap()
            .insert("uniqueId".into(), "other".into());
        assert!(normalize(&plist!({"displays":[panel.clone(), other.clone()]})).is_none());
        other.as_dictionary_mut().unwrap().remove("displayId");
        assert!(normalize(&plist!({"displays":[panel, other]})).is_none());
        assert!(size(&plist!([500.5, 900])).is_none());
    }
}
