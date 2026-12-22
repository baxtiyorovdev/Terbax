use super::Restart;
use crate::UpdateError;
use std::path::Path;

#[derive(Debug)]
pub enum Installer {}

impl Installer {
    pub const fn detect() -> Option<Self> {
        None
    }

    pub fn file_name(&self, _tag: &str) -> String {
        match *self {}
    }

    pub fn install(&self, _file: &Path, _staging: &Path) -> Result<Restart, UpdateError> {
        match *self {}
    }
}

pub const fn clean_up() {}
