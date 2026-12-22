use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A string that is wiped on drop. Deliberately has no `Debug`/`Display`.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct Secret(pub String);

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    /// Empty when the entry is new; the service then assigns an id.
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    /// Unix seconds, set by the service.
    pub updated: u64,
}

/// One of a user's vaults. The name is not secret: it is shown before unlocking.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultInfo {
    pub id: String,
    pub name: String,
}

/// What the list view needs. Carries no password and no notes.
#[derive(Clone, Serialize, Deserialize)]
pub struct EntryMeta {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub updated: u64,
}

impl From<&Entry> for EntryMeta {
    fn from(e: &Entry) -> Self {
        Self {
            id: e.id.clone(),
            title: e.title.clone(),
            username: e.username.clone(),
            url: e.url.clone(),
            updated: e.updated,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultData {
    pub entries: Vec<Entry>,
}

impl VaultData {
    /// Upper bound on the JSON size, so serialising never reallocates and
    /// leaves stale plaintext behind in freed heap blocks.
    pub(crate) fn json_bound(&self) -> usize {
        self.entries.iter().fold(64, |n, e| {
            let text = e.id.len()
                + e.title.len()
                + e.username.len()
                + e.password.len()
                + e.url.len()
                + e.notes.len();
            n + 160 + text * 6
        })
    }
}
