use serde::Serialize;
use std::fmt;

#[derive(Debug, Serialize)]
pub(crate) struct Diagnostic {
    pub code: &'static str,
    pub file: Option<&'static str>,
    pub entry: Option<String>,
    pub action: &'static str,
}

impl Diagnostic {
    pub(crate) fn discovery(code: &'static str, action: &'static str) -> Self {
        Self {
            code,
            file: None,
            entry: None,
            action,
        }
    }
    pub(crate) fn at(file: &'static str, code: &'static str, action: &'static str) -> Self {
        Self {
            code,
            file: Some(file),
            entry: None,
            action,
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.file.unwrap_or("project"))?;
        if let Some(entry) = &self.entry {
            write!(f, " packages[{entry:?}]")?;
        }
        write!(f, ": {}", self.action)
    }
}
impl std::error::Error for Diagnostic {}
