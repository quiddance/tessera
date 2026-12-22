//! Optional self-reported display metadata. Never an identity or an authorization input.
use super::*;

#[derive(Clone)]
pub struct DeviceInfo {
    name: Zeroizing<String>,
    model: Zeroizing<String>,
    platform: Zeroizing<String>,
}

impl DeviceInfo {
    pub fn new(name: &str, model: &str, platform: &str) -> Result<Self> {
        if ![name, model, platform].iter().all(|s| valid_device_name(s))
            || name.is_empty()
            || model.is_empty()
            || platform.is_empty()
            || model.len() > 80
            || platform.len() > 24
        {
            return Err(Invalid);
        }
        Ok(Self {
            name: name.to_owned().into(),
            model: model.to_owned().into(),
            platform: platform.to_owned().into(),
        })
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn model(&self) -> &str {
        &self.model
    }
    pub fn platform(&self) -> &str {
        &self.platform
    }

    pub(crate) fn write(&self, e: &mut Encoder<Vec<u8>>) {
        e.array(4)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(self.name())
            .unwrap()
            .str(self.model())
            .unwrap()
            .str(self.platform())
            .unwrap();
    }
    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != Some(4) || d.u8()? != 1 {
            return Err(Invalid);
        }
        Self::new(d.str()?, d.str()?, d.str()?)
    }
    #[cfg(all(feature = "native", tessera_platform))]
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({"name": self.name(), "model":self.model(), "platform":self.platform()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unsafe_fields() {
        for name in ["", " x", "two\nlines", "a\u{202e}b", "x\0", &"é".repeat(49)] {
            assert!(DeviceInfo::new(name, "Laptop", "macOS").is_err());
        }
        assert!(DeviceInfo::new("Office", &"a".repeat(81), "macOS").is_err());
        assert!(DeviceInfo::new("Office", "Laptop", &"b".repeat(25)).is_err());
        assert!(DeviceInfo::new("ნიკის Mac", "MacBook Pro", "macOS").is_ok());
    }
}
