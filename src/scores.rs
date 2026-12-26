use serde::{Deserialize, Serialize};

use crate::{UniqueKey, tables::Value, types::FromKeyValue};

#[derive(Deserialize, Serialize, Debug, Default, PartialEq)]
pub struct Scores {
    pub model: u32,
    inner: crate::types::ModelScores,
}

impl Scores {
    #[must_use]
    pub fn new(model: u32, inner: crate::types::ModelScores) -> Self {
        Self { model, inner }
    }

    #[must_use]
    pub fn into_inner(self) -> crate::types::ModelScores {
        self.inner
    }
}

impl FromKeyValue for Scores {
    fn from_key_value(key: &[u8], value: &[u8]) -> anyhow::Result<Self> {
        use bincode::Options;
        Ok(Self {
            model: bincode::DefaultOptions::new().deserialize(key)?,
            inner: bincode::DefaultOptions::new().deserialize(value)?,
        })
    }
}

impl UniqueKey for Scores {
    type AsBytes<'a> = Vec<u8>;

    fn unique_key(&self) -> Vec<u8> {
        use bincode::Options;
        let Ok(key) = bincode::DefaultOptions::new().serialize(&self.model) else {
            unreachable!("serialization into memory should never fail")
        };
        key
    }
}

impl Value for Scores {
    type AsBytes<'a> = Vec<u8>;

    fn value(&self) -> Vec<u8> {
        use bincode::Options;
        let Ok(value) = bincode::DefaultOptions::new().serialize(&self.inner) else {
            unreachable!("serialization into memory should never fail")
        };
        value
    }
}
