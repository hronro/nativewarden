//! What the core keeps on disk.
//!
//! Three small files, all readable only by the user:
//!
//! - `account.json`: who is logged in, their session tokens, and their keys still wrapped with
//!   the master key. Nothing in it can decrypt the vault without the master password.
//! - `vault.json`: the last sync response exactly as the server sent it, so still encrypted.
//!   It is a cache: deleting it only costs a sync.
//! - `device-id`: the identifier this installation presents to servers. It survives logout.

use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{
    api::ServerUrls,
    crypto::KdfParams,
    error::{Error, Result},
    paths::{Paths, create_private_dir},
};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Account {
    pub server: ServerUrls,
    pub email: String,
    pub kdf: KdfParams,
    /// The user key, wrapped with the master key.
    pub protected_user_key: String,
    /// The private key, wrapped with the user key.
    pub protected_private_key: Option<String>,
    pub refresh_token: Option<String>,
    pub access_token: String,
    /// Seconds since the epoch after which the access token should no longer be used.
    pub access_token_expires_at: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct VaultCache {
    /// Seconds since the epoch when this copy was downloaded.
    pub synced_at: u64,
    /// The sync response, untouched.
    pub data: serde_json::Value,
}

/// Settings a user can change by editing `settings.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Lock the vault after this many seconds without use. Zero means never.
    pub lock_timeout_secs: u64,
    /// Refresh the vault from the server when the local copy is older than this many seconds.
    /// Zero means only when asked.
    pub sync_interval_secs: u64,
    /// Take a secret off the clipboard this many seconds after an app copied it there, if it
    /// is still what is on it. Zero means never.
    pub clear_clipboard_secs: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            lock_timeout_secs: 60 * 60,
            sync_interval_secs: 60 * 60,
            clear_clipboard_secs: 90,
        }
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// A moment as the Bitwarden API writes times: UTC, to the millisecond, ISO 8601.
pub(crate) fn iso_timestamp(unix_seconds: u64) -> String {
    // Days since the epoch to a calendar date, by Howard Hinnant's `civil_from_days`. Working
    // in years that start in March puts the leap day at the end, which is what keeps this to a
    // few divisions.
    let days = (unix_seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);

    let second_of_day = unix_seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60
    )
}

pub(crate) fn load_account(paths: &Paths) -> Result<Option<Account>> {
    read_json(&paths.account_file())
}

pub(crate) fn save_account(paths: &Paths, account: &Account) -> Result<()> {
    write_json(paths, &paths.account_file(), account)
}

pub(crate) fn load_vault(paths: &Paths) -> Result<Option<VaultCache>> {
    read_json(&paths.vault_file())
}

pub(crate) fn save_vault(paths: &Paths, vault: &VaultCache) -> Result<()> {
    write_json(paths, &paths.vault_file(), vault)
}

pub(crate) fn load_settings(paths: &Paths) -> Result<Settings> {
    Ok(read_json(&paths.settings_file())?.unwrap_or_default())
}

/// Removes everything that belongs to the logged-in account.
pub(crate) fn remove_account(paths: &Paths) -> Result<()> {
    for file in [paths.account_file(), paths.vault_file()] {
        match fs::remove_file(&file) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(storage_error("remove", &file, error)),
        }
    }
    Ok(())
}

/// Returns this installation's device identifier, creating it on first use.
pub(crate) fn device_id(paths: &Paths) -> Result<String> {
    let file = paths.device_file();
    match fs::read_to_string(&file) {
        Ok(existing) if Uuid::parse_str(existing.trim()).is_ok() => {
            return Ok(existing.trim().to_owned());
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(storage_error("read", &file, error)),
    }
    let id = Uuid::new_v4().to_string();
    write_private(paths, &file, id.as_bytes())?;
    Ok(id)
}

fn read_json<T: DeserializeOwned>(file: &Path) -> Result<Option<T>> {
    let bytes = match fs::read(file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(storage_error("read", file, error)),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| Error::Storage(format!("{} is damaged: {error}", file.display())))
}

fn write_json<T: Serialize>(paths: &Paths, file: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| Error::Storage(format!("cannot encode {}: {error}", file.display())))?;
    write_private(paths, file, &bytes)
}

/// Replaces `file` atomically with a file only the user can read.
///
/// The bytes go to a temporary file in the same directory, which is then renamed over the
/// target, so a reader sees either the old contents or the new, never a partial write.
fn write_private(paths: &Paths, file: &Path, bytes: &[u8]) -> Result<()> {
    create_private_dir(&paths.data_dir)?;
    let temporary = file.with_extension(format!("tmp-{}", std::process::id()));

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut handle = options.open(&temporary)?;
        handle.write_all(bytes)?;
        handle.sync_all()?;
        fs::rename(&temporary, file)
    })();
    result.map_err(|error| {
        let _ = fs::remove_file(&temporary);
        storage_error("write", file, error)
    })
}

fn storage_error(action: &str, file: &Path, error: std::io::Error) -> Error {
    Error::Storage(format!("cannot {action} {}: {error}", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_iso_8601_in_utc() {
        assert_eq!(iso_timestamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_timestamp(1_700_000_000), "2023-11-14T22:13:20.000Z");
        // A leap day, the day after it, and the last second of a year.
        assert_eq!(iso_timestamp(1_709_164_800), "2024-02-29T00:00:00.000Z");
        assert_eq!(iso_timestamp(1_709_251_200), "2024-03-01T00:00:00.000Z");
        assert_eq!(iso_timestamp(1_735_689_599), "2024-12-31T23:59:59.000Z");
        // 2000 was a leap year although it is divisible by 100.
        assert_eq!(iso_timestamp(951_782_400), "2000-02-29T00:00:00.000Z");
    }
}
