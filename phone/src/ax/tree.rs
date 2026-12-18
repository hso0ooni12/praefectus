use std::collections::HashMap;
use std::io::Cursor;

use plist::Value;

use super::Control;

// The keyed archive is a table, not a tree. Follow one UID at a time only
// along the paths we need; never expand arbitrary objects or attributes.
#[derive(Clone, Copy)]
struct Object<'a> {
    table: &'a [Value],
    value: &'a Value,
}

impl<'a> Object<'a> {
    fn root(archive: &'a Value) -> Option<Self> {
        let table = archive.as_dictionary()?.get("$objects")?.as_array()?;
        if table.len() > 100_000 {
            return None;
        }
        Self {
            table,
            value: archive,
        }
        .field("$top")?
        .field("root")
    }

    fn resolve(self, value: &'a Value) -> Option<Self> {
        let value = match value.as_uid() {
            Some(uid) => self.table.get(usize::try_from(uid.get()).ok()?)?,
            None => value,
        };
        Some(Self { value, ..self })
    }

    fn field(self, name: &str) -> Option<Self> {
        self.resolve(self.value.as_dictionary()?.get(name)?)
    }

    fn class(self) -> Option<&'a str> {
        self.field("$class")?.field("$classname")?.value.as_string()
    }

    fn text(self) -> Option<&'a str> {
        self.value
            .as_string()
            .or_else(|| self.field("NS.string")?.value.as_string())
    }

    fn number(self) -> Option<u64> {
        self.value
            .as_unsigned_integer()
            .or_else(|| self.value.as_boolean().map(u64::from))
    }

    fn id(self) -> Option<(u64, u64)> {
        (self.class()? == "AXPTranslationObject").then_some(())?;
        Some((
            self.field("pid")?.number()?,
            self.field("objectID")?.number()?,
        ))
    }

    fn list(self) -> Option<&'a [Value]> {
        Some(self.field("NS.objects")?.value.as_array()?)
    }

    fn entries(self) -> Option<impl Iterator<Item = (&'a Value, &'a Value)>> {
        let keys = self.field("NS.keys")?.value.as_array()?;
        let values = self.list()?;
        (keys.len() == values.len() && keys.len() <= 128).then(|| keys.iter().zip(values))
    }
}

pub(super) fn selector(bytes: &[u8]) -> Option<String> {
    if bytes.len() > 4096 {
        return None;
    }
    Some(Object::root(&parse(bytes)?)?.text()?.to_owned())
}

pub(super) fn decode(aux: &[u8]) -> Option<Vec<Control>> {
    // DTX primitive dictionary: a single null-keyed byte array (archived NSData).
    let (header, bytes) = aux.split_at_checked(28)?;
    if u64::from_le_bytes(header[8..16].try_into().ok()?) != (aux.len() - 16) as u64
        || header[16] != 10 || header[20] != 2 // higher bytes are primitive flags
        || u32::from_le_bytes(header[24..].try_into().ok()?) as usize != bytes.len()
    {
        return None;
    }
    let outer = parse(bytes)?;
    let data = Object::root(&outer)?;
    let inner = parse(
        data.value
            .as_data()
            .or_else(|| data.field("NS.data")?.value.as_data())?,
    )?;
    let response = Object::root(&inner)?;
    if response.class()? != "AXPTranslatorResponse"
        || response.field("associatedRequestType")?.number()? != 11
        || response
            .field("error")
            .is_some_and(|v| v.number() != Some(0))
    {
        return None;
    }
    let result = response.field("resultData")?;
    let dump = result.entries()?.find_map(|(k, v)| {
        (result.resolve(k)?.text()? == "treeDump").then(|| result.resolve(v))?
    })?;
    let records = dump.list()?;
    if records.len() > 2048 {
        return None;
    }
    let mut root = None;
    let mut application = None;
    let mut nodes = HashMap::new();
    for record in records {
        let record = dump.resolve(record)?;
        match record.field("associatedRequestType")?.number()? {
            kind @ (1 | 4) => {
                // A process-specific application token cannot establish foreground.
                let slot = if kind == 4 {
                    &mut root
                } else {
                    &mut application
                };
                if slot.replace(record.field("resultData")?.id()?).is_some() {
                    return None;
                }
            }
            5 => {
                let id = record.field("associatedTranslationObject")?.id()?;
                if nodes.insert(id, record.field("resultData")?).is_some() {
                    return None;
                }
            }
            _ => (),
        }
    }
    let root = root?;
    if application.is_some_and(|id| id != root) {
        return None;
    }
    let mut stack = vec![root];
    let mut controls = Vec::new();
    let mut screen = None;
    let mut edges = 0;
    while let Some(id) = stack.pop() {
        if id.0 == 0 || id.0 != root.0 {
            continue;
        }
        let Some(node) = nodes.remove(&id) else {
            continue;
        };
        let mut attrs = HashMap::new();
        for (k, v) in node.entries()? {
            let key = node.resolve(k)?.number()?;
            if matches!(key, 8 | 9 | 21 | 27 | 32 | 33 | 61 | 66 | 77)
                && attrs.insert(key, node.resolve(v)?).is_some()
            {
                return None;
            }
        }
        let number = |k, default| attrs.get(&k).map_or(Some(default), |v| v.number());
        let traits = number(77, 0)?;
        let kind = number(61, 0)?;
        // Prune the whole subtree: remote coordinates are host-relative and
        // even ordinary-looking text fields can represent a passcode entry.
        if number(66, 0)? != 0
            || number(27, 1)? != 1
            || number(32, 1)? != 1
            || traits & ((1 << 34) | (1 << 18) | (1 << 10) | (1 << 8) | (1 << 5)) != 0
            || matches!(kind, 19 | 20 | 45 | 49 | 50 | 52)
        {
            continue;
        }
        if id == root {
            let [x, y, w, h] = rect(*attrs.get(&21)?)?;
            if x != 0.0
                || y != 0.0
                || !matches!(kind, 0 | 2)
                || w.min(h) < 300.0
                || w.max(h) > 1600.0
                || w.max(h) / w.min(h) > 2.5
            {
                return None;
            }
            screen = Some((w, h));
        } else if let Some(control) = control(&attrs, kind, traits, screen?) {
            controls.push(control);
            if controls.len() == 128 {
                break;
            }
        }
        if let Some(list) = [9, 8].into_iter().find_map(|key| attrs.get(&key)?.list()) {
            edges += list.len();
            if edges > 8192 {
                return None;
            }
            for child in list.iter().rev() {
                stack.push(node.resolve(child)?.id()?);
            }
        }
    }
    (!controls.is_empty()).then_some(controls)
}

fn rect(frame: Object<'_>) -> Option<[f64; 4]> {
    let text = frame.field("NS.rectval")?.text()?;
    if text.len() > 160 {
        return None;
    }
    let mut fields = text.trim_matches(['{', '}']).split(',');
    let mut result = [0.0_f64; 4];
    for n in &mut result {
        *n = fields
            .next()?
            .trim()
            .trim_matches(['{', '}'])
            .trim()
            .parse()
            .ok()?;
        if !n.is_finite() {
            return None;
        }
    }
    fields.next().is_none().then_some(result)
}

fn control(
    attrs: &HashMap<u64, Object<'_>>,
    kind: u64,
    traits: u64,
    (width, height): (f64, f64),
) -> Option<Control> {
    let role = match kind {
        9 | 10 | 12..=17 | 54 | 80 => "button",
        40 | 41 => "switch",
        42 => "link",
        44 => "icon",
        75 => "cell",
        0 | 1 if traits & (1 << 53) != 0 => "switch",
        0 | 1 if traits & 2 != 0 => "link",
        0 | 1 if traits & 1 != 0 => "button",
        0 | 1 if traits & (1 << 6) != 0 => "text",
        _ => return None,
    };
    let label = attrs.get(&33)?.text()?;
    let readable = matches!(role, "text" | "cell");
    if label.len() > if readable { 2048 } else { 256 }
        || label.trim().is_empty()
        || label
            .chars()
            .any(|c| c.is_control() && !(readable && c.is_ascii_whitespace()))
    {
        return None;
    }
    let [x, y, w, h] = rect(*attrs.get(&21)?)?;
    if x < 0.0 || y < 0.0 || w <= 0.0 || h <= 0.0 || x + w > width || y + h > height {
        return None;
    }
    Some(Control {
        label: label.split_whitespace().collect::<Vec<_>>().join(" "),
        role: role.into(),
        aspect: width / height,
        x: (x + w / 2.0) / width,
        y: (y + h / 2.0) / height,
    })
}

fn parse(bytes: &[u8]) -> Option<Value> {
    // A small binary plist can alias a large string or container many times.
    // Budget expanded data and depth before plist materializes a recursive Value.
    fn integer(bytes: &[u8]) -> Option<usize> {
        let mut word = [0u8; 8];
        word.get_mut(8usize.checked_sub(bytes.len())?..)?
            .copy_from_slice(bytes);
        usize::try_from(u64::from_be_bytes(word)).ok()
    }

    fn visit(bytes: &[u8], id: usize, depth: usize, budget: &mut usize) -> Option<()> {
        *budget = budget.checked_sub(64)?;
        let trailer = bytes.last_chunk::<32>()?;
        let offset_size = trailer[6] as usize;
        let refs = trailer[7] as usize;
        let offsets = bytes.get(integer(&trailer[24..])?..)?;
        let offset = integer(
            offsets
                .get(id.checked_mul(offset_size)?..)?
                .get(..offset_size)?,
        )?;
        let (&tag, mut body) = bytes.get(offset..)?.split_first()?;
        let kind = tag >> 4;
        if !matches!(kind, 4..=6 | 10 | 13) {
            return Some(());
        }
        let mut len = usize::from(tag & 15);
        if len == 15 {
            let (&size, rest) = body.split_first()?;
            let (count, rest) = rest.split_at_checked(1 << (size & 3))?;
            len = integer(count)?;
            body = rest;
        }
        if kind <= 6 {
            *budget = budget.checked_sub(len.checked_mul(if kind == 6 { 3 } else { 1 })?)?;
        } else {
            let count = len.checked_mul(if kind == 13 { 2 } else { 1 })?;
            let children = body.get(..count.checked_mul(refs)?)?;
            for child in children.chunks_exact(refs) {
                visit(bytes, integer(child)?, depth.checked_sub(1)?, budget)?;
            }
        }
        Some(())
    }

    let trailer = bytes.last_chunk::<32>()?;
    if !bytes.starts_with(b"bplist00") || trailer[7] == 0 || integer(&trailer[8..16])? > 300_000 {
        return None;
    }
    let mut budget = 24 << 20;
    visit(bytes, integer(&trailer[16..24])?, 12, &mut budget)?;
    Value::from_reader(Cursor::new(bytes)).ok()
}
