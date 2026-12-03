//! The settings: what the user decides about how the app behaves.

use super::{App, Problem};
use crate::Shortcut;
use crate::store::{Settings, SshAsk};

/// Something about how the app behaves that the user decides. Each is a number: of seconds,
/// where zero means never, or for a yes or a no, one or zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    /// How long the vault stays open without being used. Zero: until it is locked.
    LockTimeout,
    /// Whether the vault is locked when the machine goes to sleep, its screen is locked, or
    /// the person's session is switched away from: one or zero.
    LockWhenAway,
    /// How old the copy of the vault may be before it is fetched again. Zero: only when
    /// asked.
    SyncInterval,
    /// How long a copied secret stays on the clipboard. Zero: until something else is
    /// copied.
    ClearClipboard,
    /// Whether the icons of websites are fetched and shown: one or zero.
    WebsiteIcons,
    /// Whether this is an SSH agent, which lets `ssh` and `git` use the vault's SSH keys:
    /// one or zero.
    SshAgent,
    /// When the SSH agent asks before it uses a key: zero for every time, one for the first
    /// time for each key after the vault is unlocked, two for never.
    SshAgentAsk,
    /// How many characters a generated password has.
    GeneratorLength,
    /// Whether a generated password has lower-case letters in it: one or zero. So with the
    /// next three, for upper-case letters, digits and symbols. One of the four has to be
    /// on, and turning the last one off is refused.
    GeneratorLowercase,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorUppercase,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorDigits,
    /// See [`Setting::GeneratorLowercase`].
    GeneratorSymbols,
    /// Whether a generated password leaves out the characters that are taken for one
    /// another, l, I, O, 1 and 0: one or zero.
    GeneratorAvoidAmbiguous,
    /// Whether the app keeps an icon where the system has such things, the menu bar or the
    /// tray, by which it is found while it has no window open: one or zero.
    StatusIcon,
    /// Whether the app types a login into the window of another program when its shortcut
    /// is pressed there: one or zero.
    Autotype,
    /// Whether browsers are told where to find this program, and their extension is given
    /// the logins for the page it asks about: one or zero.
    Browser,
    /// Whether the browsers' extension fills in at once where there is exactly one login
    /// for the page, and lists it only when it is called there again: one or zero.
    BrowserFillsAtOnce,
}

/// What the number that a [`Setting`] is stands for, which says how a shell words it and
/// what it is chosen with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingKind {
    /// A yes or a no: one or zero.
    YesOrNo,
    /// A length of time in seconds, where zero is never.
    Duration,
    /// A count of characters.
    Count,
    /// When the SSH agent asks before it uses a key: [`SshAsk`] as a number, which
    /// [`SshAsk::as_number`] and [`SshAsk::from_number`] go between.
    SshAsk,
}

impl Setting {
    /// What its number stands for.
    pub fn kind(self) -> SettingKind {
        match self {
            Setting::LockTimeout | Setting::SyncInterval | Setting::ClearClipboard => {
                SettingKind::Duration
            }
            Setting::LockWhenAway
            | Setting::WebsiteIcons
            | Setting::SshAgent
            | Setting::GeneratorLowercase
            | Setting::GeneratorUppercase
            | Setting::GeneratorDigits
            | Setting::GeneratorSymbols
            | Setting::GeneratorAvoidAmbiguous
            | Setting::StatusIcon
            | Setting::Autotype
            | Setting::Browser
            | Setting::BrowserFillsAtOnce => SettingKind::YesOrNo,
            Setting::SshAgentAsk => SettingKind::SshAsk,
            Setting::GeneratorLength => SettingKind::Count,
        }
    }

    /// What a shell offers to choose from, in the order to offer it.
    fn offered(self) -> &'static [u64] {
        match self {
            Setting::LockTimeout => &[60, 300, 900, 1_800, 3_600, 14_400, 0],
            Setting::SyncInterval => &[900, 1_800, 3_600, 21_600, 86_400, 0],
            Setting::ClearClipboard => &[10, 30, 60, 90, 120, 300, 0],
            Setting::LockWhenAway
            | Setting::WebsiteIcons
            | Setting::SshAgent
            | Setting::GeneratorLowercase
            | Setting::GeneratorUppercase
            | Setting::GeneratorDigits
            | Setting::GeneratorSymbols
            | Setting::GeneratorAvoidAmbiguous
            | Setting::StatusIcon
            | Setting::Autotype
            | Setting::Browser
            | Setting::BrowserFillsAtOnce => &[0, 1],
            Setting::SshAgentAsk => &[0, 1, 2],
            Setting::GeneratorLength => &[8, 12, 14, 16, 18, 20, 24, 28, 32, 40, 48, 64, 96, 128],
        }
    }

    fn read(self, settings: &Settings) -> u64 {
        match self {
            Setting::LockTimeout => settings.lock_timeout_secs,
            Setting::LockWhenAway => u64::from(settings.lock_when_away),
            Setting::SyncInterval => settings.sync_interval_secs,
            Setting::ClearClipboard => settings.clear_clipboard_secs,
            Setting::WebsiteIcons => u64::from(settings.website_icons),
            Setting::SshAgent => u64::from(settings.ssh_agent),
            Setting::SshAgentAsk => settings.ssh_agent_ask.as_number(),
            Setting::GeneratorLength => settings.generator.length as u64,
            Setting::GeneratorLowercase => u64::from(settings.generator.lowercase),
            Setting::GeneratorUppercase => u64::from(settings.generator.uppercase),
            Setting::GeneratorDigits => u64::from(settings.generator.digits),
            Setting::GeneratorSymbols => u64::from(settings.generator.symbols),
            Setting::GeneratorAvoidAmbiguous => u64::from(settings.generator.avoid_ambiguous),
            Setting::StatusIcon => u64::from(settings.status_icon),
            Setting::Autotype => u64::from(settings.autotype),
            Setting::Browser => u64::from(settings.browser),
            Setting::BrowserFillsAtOnce => u64::from(settings.browser_fills_at_once),
        }
    }

    fn write(self, settings: &mut Settings, value: u64) {
        match self {
            Setting::LockTimeout => settings.lock_timeout_secs = value,
            Setting::LockWhenAway => settings.lock_when_away = value != 0,
            Setting::SyncInterval => settings.sync_interval_secs = value,
            Setting::ClearClipboard => settings.clear_clipboard_secs = value,
            Setting::WebsiteIcons => settings.website_icons = value != 0,
            Setting::SshAgent => settings.ssh_agent = value != 0,
            Setting::SshAgentAsk => {
                // Anything that is not one of the three is the careful one.
                settings.ssh_agent_ask = SshAsk::from_number(value).unwrap_or(SshAsk::Always);
            }
            Setting::GeneratorLength => {
                settings.generator.length = usize::try_from(value).unwrap_or(usize::MAX)
            }
            Setting::GeneratorLowercase => settings.generator.lowercase = value != 0,
            Setting::GeneratorUppercase => settings.generator.uppercase = value != 0,
            Setting::GeneratorDigits => settings.generator.digits = value != 0,
            Setting::GeneratorSymbols => settings.generator.symbols = value != 0,
            Setting::GeneratorAvoidAmbiguous => settings.generator.avoid_ambiguous = value != 0,
            Setting::StatusIcon => settings.status_icon = value != 0,
            Setting::Autotype => settings.autotype = value != 0,
            Setting::Browser => settings.browser = value != 0,
            Setting::BrowserFillsAtOnce => settings.browser_fills_at_once = value != 0,
        }
    }
}

impl App {
    /// What a setting is, and what a shell offers to choose from: the usual values, and
    /// whatever it is set to if that is none of them.
    pub fn setting(&self, setting: Setting) -> (u64, Vec<u64>) {
        let value = setting.read(&self.core.settings());
        let mut offered = setting.offered().to_vec();
        if !offered.contains(&value) {
            offered.push(value);
        }
        (value, offered)
    }

    /// Changes a setting, at once and for good. If it cannot be written down, that is the
    /// [`Problem`], and so it is unless the vault is open: no setting is changed while it
    /// is locked or nobody is logged in, which the view says beforehand as
    /// [`Command::ChangeSettings`](super::Command). A shell that lets one be chosen all
    /// the same has it put back by the revision going up.
    pub fn set_setting(&self, setting: Setting, value: u64) {
        {
            // Held from before the change until it has been counted. The core says
            // that something changed, and what hears that works the view out again on
            // a thread of its own: were it to get in between, it would find settings it
            // has not shown and count the one change a second time.
            let mut ui = self.ui();
            let mut settings = self.core.settings();
            setting.write(&mut settings, value);
            // What a password is made of has to be something a password can be made of.
            // A change that would leave nothing to make one from is not made.
            let result = settings
                .generator
                .check()
                .and_then(|()| self.core.set_settings(settings));
            // Up whether or not it was taken: a shell that showed the choice puts back
            // what is so.
            ui.settings_revision += 1;
            ui.settings_shown = self.core.settings();
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }

    /// The shortcut that asks for a login to be typed into the window in front, which a
    /// shell listens for while [`Setting::Autotype`] is on.
    pub fn typing_shortcut(&self) -> Shortcut {
        Shortcut::parse(&self.core.settings().autotype_shortcut).unwrap_or(Shortcut::USUAL)
    }

    /// Changes that shortcut, at once and for good, like any setting: only while the
    /// vault is open, and only to keys that make a shortcut. Anything else is the
    /// [`Problem`], and the revision goes up all the same, for a shell to put back what
    /// is so.
    pub fn set_typing_shortcut(&self, shortcut: Shortcut) {
        {
            // Held from before the change until it has been counted: see `set_setting`.
            let mut ui = self.ui();
            let mut settings = self.core.settings();
            let result = if shortcut.is_one() {
                settings.autotype_shortcut = shortcut.to_text();
                self.core.set_settings(settings)
            } else {
                Err(crate::Error::InvalidInput(
                    "those keys do not make a shortcut".into(),
                ))
            };
            ui.settings_revision += 1;
            ui.settings_shown = self.core.settings();
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }

    /// Whether the app keeps its window to itself as it starts, and is found by its icon.
    ///
    /// It does when it was not its user who started it and it keeps an icon to be found
    /// by. Something else starts it when the system does as its user logs in to the
    /// machine, or when a part of the app that runs elsewhere wants something of it: then
    /// nobody asked for a window. With no icon there would be no way to the app at all, so
    /// its window is there. What started it only a shell knows, and says as `by_the_user`.
    ///
    /// This goes by a setting that is read before the vault has been opened, which is one
    /// of the two that are taken from the settings file on trust.
    pub fn starts_quietly(&self, by_the_user: bool) -> bool {
        !by_the_user && self.core.settings().status_icon
    }

    /// Says that the person has been told what [`View::notice`](super::View::notice) had
    /// for them, which then goes away.
    pub fn dismiss_notice(&self) {
        self.core.settings_reset_was_told();
        self.refresh();
    }
}
