//! Explicit record organization. A Scope is NOT an authentication credential.
//! Trusted callers must bind it to their principal before querying. Legacy rows
//! remain unscoped, never silently assigned to a tenant from a namespace.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ScopeWire", into = "ScopeWire")]
pub struct Scope {
    tenant_id: String,
    project_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeWire {
    tenant_id: String,
    project_id: String,
}

impl Scope {
    pub fn new(
        tenant_id: impl Into<String>,
        project_id: impl Into<String>,
    ) -> Result<Self, String> {
        let tenant_id = tenant_id.into();
        let project_id = project_id.into();
        for (name, value) in [("tenant_id", &tenant_id), ("project_id", &project_id)] {
            if value.is_empty()
                || value.len() > 128
                || value == "."
                || value == ".."
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err(format!(
                    "invalid {name}: expected an explicit 1..128 byte identifier"
                ));
            }
        }
        Ok(Self {
            tenant_id,
            project_id,
        })
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn project_id(&self) -> &str {
        &self.project_id
    }
}

impl TryFrom<ScopeWire> for Scope {
    type Error = String;
    fn try_from(value: ScopeWire) -> Result<Self, Self::Error> {
        Self::new(value.tenant_id, value.project_id)
    }
}

impl From<Scope> for ScopeWire {
    fn from(value: Scope) -> Self {
        Self {
            tenant_id: value.tenant_id,
            project_id: value.project_id,
        }
    }
}
