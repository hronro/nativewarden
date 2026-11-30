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

/// What unlocking with this device needs: see `Core::enable_device_unlock`.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct DeviceUnlock {
    /// What the platform needs in order to have its secret made again, in base64. It is
    /// the platform's own, and means nothing here.
    pub handle: String,
    /// The user key, wrapped under the key made from that secret.
    pub wrapped_user_key: String,
}

/// Settings a user can change by editing `settings.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Lock the vault after this many seconds without use. Zero means never.
    pub lock_timeout_secs: u64,
    /// Lock the vault when the machine goes to sleep, when its screen is locked, and when
    /// the person's session is switched away from. An app can tell; the agent that the
    /// command line starts cannot, and goes by the time alone.
    pub lock_when_away: bool,
    /// Refresh the vault from the server when the local copy is older than this many seconds.
    /// Zero means only when asked.
    pub sync_interval_secs: u64,
    /// Take a secret off the clipboard this many seconds after an app copied it there, if it
    /// is still what is on it. Zero means never.
    pub clear_clipboard_secs: u64,
    /// Show the icons of the websites that logins are for. They come from the server's icon
    /// service, which is thereby told which sites those are.
    pub website_icons: bool,
    /// Be an SSH agent: let `ssh` and `git` use the vault's SSH keys, without the keys
    /// leaving the vault.
    pub ssh_agent: bool,
    /// When the SSH agent asks the user before it signs with a key.
    pub ssh_agent_ask: SshAsk,
    /// What a password that an app generates is made of.
    pub generator: crate::generator::PasswordOptions,
    /// Whether an app keeps an icon in the menu bar, or the tray, by which it is found
    /// while it has no window open.
    pub status_icon: bool,
}

impl Settings {
    /// The settings as the profile at `paths` has them written down, or as they are when
    /// nothing is written down. For a program that only reads them: whatever holds the
    /// vault has its own copy, and is where they are changed.
    pub fn read(paths: &Paths) -> Result<Settings> {
        load_settings(paths)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            lock_timeout_secs: 60 * 60,
            lock_when_away: true,
            sync_interval_secs: 60 * 60,
            clear_clipboard_secs: 90,
            website_icons: true,
            ssh_agent: false,
            ssh_agent_ask: SshAsk::Always,
            generator: crate::generator::PasswordOptions::default(),
            status_icon: true,
        }
    }
}

/// When the SSH agent asks the user before it signs with a key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAsk {
    /// Every time.
    #[default]
    Always,
    /// The first time a key is used after the vault was unlocked. Locking the vault forgets
    /// what was allowed.
    UntilLocked,
    /// Never: a key is used whenever something asks, as long as the vault is unlocked.
    Never,
}

impl SshAsk {
    /// The number that stands for it where a setting is a number: what a shell is given,
    /// and gives back, for the one the user chose.
    pub fn as_number(self) -> u64 {
        match self {
            SshAsk::Always => 0,
            SshAsk::UntilLocked => 1,
            SshAsk::Never => 2,
        }
    }

    /// What a number stands for, if it stands for anything.
    pub fn from_number(number: u64) -> Option<SshAsk> {
        [SshAsk::Always, SshAsk::UntilLocked, SshAsk::Never]
            .into_iter()
            .find(|ask| ask.as_number() == number)
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// Reads a moment as the Bitwarden API writes times, and as [`iso_timestamp`] does: a date,
/// a `T`, a time of day with or without a fraction of a second, and either `Z` or an offset
/// from UTC. Gives the seconds since the epoch, or nothing for anything else, and for a
/// moment before the epoch.
pub(crate) fn unix_seconds(text: &str) -> Option<u64> {
    let (date, time) = text.trim().split_once(['T', 't', ' '])?;
    let mut date = date.splitn(3, '-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);

    // The time of day ends where the offset begins.
    let zone_at = time.find(['Z', 'z', '+', '-']).unwrap_or(time.len());
    let (time, zone) = time.split_at(zone_at);
    let offset = match zone {
        "" | "Z" | "z" => 0,
        _ => {
            let sign = if zone.starts_with('-') { -1 } else { 1 };
            let (hours, minutes) = zone[1..].split_once(':')?;
            let (hours, minutes) = (hours.parse::<i64>().ok()?, minutes.parse::<i64>().ok()?);
            // No place is a day from Greenwich, and a number that is more is not an offset.
            if !(0..24).contains(&hours) || !(0..60).contains(&minutes) {
                return None;
            }
            sign * (hours * 3_600 + minutes * 60)
        }
    };
    let mut time = time.splitn(3, ':');
    let hour = time.next()?.parse::<i64>().ok()?;
    let minute = time.next()?.parse::<i64>().ok()?;
    let second = match time.next() {
        Some(second) => second.split('.').next()?.parse::<i64>().ok()?,
        None => 0,
    };
    // A year of more digits than this is not a date, and would not fit in what follows.
    let in_range = (1..=9_999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..=60).contains(&second);
    if !in_range {
        return None;
    }

    // A calendar date to days since the epoch, by Howard Hinnant's `days_from_civil`: the
    // other direction of what `iso_timestamp` does.
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    u64::try_from(days * 86_400 + hour * 3_600 + minute * 60 + second - offset).ok()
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

/// What was kept for unlocking with this device. A file that cannot be read is as good as
/// none: the master password still opens the vault, and it can be set up again.
pub(crate) fn load_device_unlock(paths: &Paths) -> Option<DeviceUnlock> {
    read_json(&paths.device_unlock_file()).ok().flatten()
}

pub(crate) fn save_device_unlock(paths: &Paths, device_unlock: &DeviceUnlock) -> Result<()> {
    write_json(paths, &paths.device_unlock_file(), device_unlock)
}

pub(crate) fn remove_device_unlock(paths: &Paths) -> Result<()> {
    let file = paths.device_unlock_file();
    match fs::remove_file(&file) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(storage_error("remove", &file, error))
        }
        _ => Ok(()),
    }
}

pub(crate) fn load_settings(paths: &Paths) -> Result<Settings> {
    Ok(read_json(&paths.settings_file())?.unwrap_or_default())
}

/// Writes the settings. Whatever else is in the file, such as a setting of a newer version
/// of this program, stays as it is.
pub(crate) fn save_settings(paths: &Paths, settings: &Settings) -> Result<()> {
    let file = paths.settings_file();
    let mut kept: serde_json::Map<String, serde_json::Value> =
        read_json(&file).ok().flatten().unwrap_or_default();
    let ours = serde_json::to_value(settings)
        .map_err(|error| Error::Storage(format!("cannot encode the settings: {error}")))?;
    if let serde_json::Value::Object(ours) = ours {
        kept.extend(ours);
    }
    let bytes = serde_json::to_vec_pretty(&kept)
        .map_err(|error| Error::Storage(format!("cannot encode the settings: {error}")))?;
    write_private(paths, &file, &bytes)
}

/// Removes everything that belongs to the logged-in account.
pub(crate) fn remove_account(paths: &Paths) -> Result<()> {
    // The user key that was kept for this device goes first: without the account it is
    // for, it is only a risk.
    for file in [
        paths.device_unlock_file(),
        paths.account_file(),
        paths.vault_file(),
    ] {
        match fs::remove_file(&file) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(storage_error("remove", &file, error)),
        }
    }
    let icons = paths.icons_dir();
    crate::icons::remove_cache(&icons).map_err(|error| storage_error("remove", &icons, error))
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
    fn a_timestamp_is_read_back_as_the_moment_it_names() {
        for moment in [
            0,
            1,
            951_782_400,
            1_700_000_000,
            1_709_164_800,
            1_735_689_599,
            4_102_444_800,
        ] {
            assert_eq!(unix_seconds(&iso_timestamp(moment)), Some(moment));
        }
        // The forms servers write: with and without a fraction, of whatever length, and with
        // an offset instead of `Z`.
        assert_eq!(unix_seconds("2023-11-14T22:13:20Z"), Some(1_700_000_000));
        assert_eq!(
            unix_seconds("2023-11-14T22:13:20.1234567Z"),
            Some(1_700_000_000)
        );
        assert_eq!(
            unix_seconds("2023-11-14T22:13:20.123456"),
            Some(1_700_000_000)
        );
        assert_eq!(
            unix_seconds("2023-11-15T00:13:20+02:00"),
            Some(1_700_000_000)
        );
        assert_eq!(
            unix_seconds("2023-11-14T17:43:20.5-04:30"),
            Some(1_700_000_000)
        );
        assert_eq!(unix_seconds(" 2023-11-14 22:13:20Z "), Some(1_700_000_000));
        for nothing in [
            "",
            "yesterday",
            "2023-11-14",
            "2023-13-14T00:00:00Z",
            "2023-11-14T25:00:00Z",
            "1969-12-31T23:59:59Z",
            "2023-11-14T22:13:20+0200",
            // Numbers that are no part of a date, and would not fit in the sums.
            "99999999999999999-01-01T00:00:00Z",
            "10000-01-01T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2023-11-14T22:13:20+99999999999999999:00",
            "2023-11-14T22:13:20+24:00",
            "2023-11-14T22:13:20-01:60",
        ] {
            assert_eq!(unix_seconds(nothing), None, "{nothing:?}");
        }
    }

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
