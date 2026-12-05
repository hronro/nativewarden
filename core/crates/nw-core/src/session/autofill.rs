//! Logins for whatever asks for one: which are offered, what a system that suggests them by
//! itself is told, and the one that is filled in. The rules are in [`crate::autofill`], and
//! for a page in a browser in [`crate::browser`] as well.

use super::Core;
use crate::{
    autofill::{self, FillCandidate, FillCredential, FillIdentity, FillTarget},
    autotype,
    browser::{self, CalledBy, Has, PageField, PageFill, PageLogin, PageLogins, Part},
    error::{Error, Result},
    store::unix_now,
    totp,
};

impl Core {
    /// The logins to offer, by name.
    ///
    /// With nothing looked for, they are the logins for any of `targets`: for the page or
    /// the app that asks. With `search`, they are the logins anywhere in the vault that
    /// have it in their name, their username or one of their addresses, for someone whose
    /// login was not among the first.
    pub fn fill_candidates(
        &self,
        targets: &[FillTarget],
        search: &str,
    ) -> Result<Vec<FillCandidate>> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        let needle = search.trim().to_lowercase();
        Ok(unlocked
            .summaries
            .iter()
            .zip(&unlocked.fills)
            .filter_map(|(summary, facts)| Some((summary, facts.as_ref()?)))
            .filter(|(summary, facts)| {
                if needle.is_empty() {
                    autofill::offers(summary, facts, targets, &unlocked.equivalents)
                } else {
                    autofill::finds(summary, facts, &needle)
                }
            })
            .map(|(summary, facts)| autofill::candidate(summary, facts))
            .collect())
    }

    /// The logins to offer for typing into a window, by name: see [`crate::autotype`].
    ///
    /// With nothing looked for, they are the logins that say they are for a window with
    /// this title. With `search`, they are the logins anywhere in the vault that have it
    /// in their name, their username or one of their addresses.
    pub fn type_candidates(&self, title: &str, search: &str) -> Result<Vec<FillCandidate>> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        let needle = search.trim().to_lowercase();
        let title = title.to_lowercase();
        Ok(unlocked
            .summaries
            .iter()
            .zip(&unlocked.fills)
            .filter_map(|(summary, facts)| Some((summary, facts.as_ref()?)))
            .filter(|(summary, facts)| {
                if needle.is_empty() {
                    autotype::offers(summary, facts, &title)
                } else {
                    autofill::finds(summary, facts, &needle)
                }
            })
            .map(|(summary, facts)| autofill::candidate(summary, facts))
            .collect())
    }

    /// What a system that suggests logins by itself is told: for every login with a
    /// username and a password, where it belongs and whose it is, and nothing secret. It
    /// does not count as use of the vault, since nobody asked for a login.
    pub fn fill_identities(&self) -> Result<Vec<FillIdentity>> {
        let state = self.state();
        let unlocked = state.unlocked()?;
        Ok(unlocked
            .summaries
            .iter()
            .zip(&unlocked.fills)
            .filter_map(|(summary, facts)| Some((summary, facts.as_ref()?)))
            .flat_map(|(summary, facts)| autofill::identities(summary, facts))
            .collect())
    }

    /// The login with this id, to be filled in: its username, its password, and its
    /// authenticator's code for now if it has one.
    ///
    /// An item that asks for the master password again gives nothing without it:
    /// [`Error::PasswordRequired`] if none comes along, and [`Error::WrongPassword`] if it
    /// is not the one. Checking takes as long as unlocking does. Nothing is given from the
    /// trash.
    pub async fn fill_credential(
        &self,
        id: &str,
        password: Option<&str>,
    ) -> Result<FillCredential> {
        let item = self.peek_item(id)?;
        let login = item
            .login
            .as_ref()
            .filter(|_| !item.trashed)
            .ok_or_else(|| Error::NotFound(id.to_owned()))?;
        if item.reprompt {
            match password {
                Some(password) => self.verify_password(password).await?,
                None => return Err(Error::PasswordRequired),
            }
        }
        self.note_use();
        Ok(FillCredential {
            username: login.username.clone().unwrap_or_default(),
            password: login.password.clone().unwrap_or_default(),
            // A key that cannot be read makes no code, and the rest is still worth having.
            code: login
                .totp
                .as_deref()
                .filter(|key| !key.is_empty())
                .and_then(|key| totp::code(key, unix_now()).ok()),
        })
    }

    /// The logins a browser's extension is told of at a page that a browser shows.
    ///
    /// With nothing looked for, they are the logins for the page's address, and no others.
    /// With `search`, they are the logins anywhere in the vault that have it in their
    /// name, their username or one of their addresses, for someone whose login is not
    /// among those for the page: no more than a short list of them, and each said to be
    /// for this page or not.
    ///
    /// Where there is exactly one login for the page, it is also said to be the one to
    /// fill in at once, if the settings say so, if `called` says it was the browser's own
    /// button or keys that called the extension, and unless `filled_before` says that the
    /// page was filled in at once already: see [`browser::at_once`].
    ///
    /// Nothing is told unless the settings say that browsers are answered, and nothing to
    /// what is not a website's page.
    pub fn browser_logins(
        &self,
        page: &str,
        search: &str,
        called: CalledBy,
        filled_before: bool,
    ) -> Result<PageLogins> {
        let page = self.browser_page(page)?;
        let here = self.fill_candidates(&[FillTarget::Url(page.to_owned())], "")?;
        let told = |candidate: FillCandidate, here: bool| PageLogin {
            id: candidate.id,
            name: candidate.name,
            username: candidate.username,
            reprompt: candidate.reprompt,
            here,
        };
        let looked_for = !search.trim().is_empty();
        let logins: Vec<PageLogin> = if looked_for {
            self.fill_candidates(&[], search)?
                .into_iter()
                .take(browser::MOST_FOUND)
                .map(|candidate| {
                    let is_here = here.iter().any(|one| one.id == candidate.id);
                    told(candidate, is_here)
                })
                .collect()
        } else {
            here.into_iter()
                .map(|candidate| told(candidate, true))
                .collect()
        };
        let at_once = browser::at_once(
            &logins,
            self.settings().browser_fills_at_once,
            called,
            filled_before,
            looked_for,
        );
        Ok(PageLogins { logins, at_once })
    }

    /// What the browser's extension puts into the page, for the login that was chosen
    /// there: which of the page's fields get what. `fields` is what the page has to type
    /// into, as the extension found it, and [`crate::browser`] says which of them is for
    /// what.
    ///
    /// A login that is for the page is given. One that is for another place is given only
    /// with `elsewhere`, which says that the person was shown that it is not for this
    /// page and chose it all the same: the extension asks that before it asks for the
    /// login, and without it the login is not found here, as one that is not there is
    /// not. So a page that only looks like another cannot be given the other's login by
    /// an extension that did not ask.
    ///
    /// An item that asks for the master password again gives nothing here,
    /// [`Error::PasswordRequired`], since a browser is not where the master password is
    /// typed. No fields to fill is an answer, and not a failure: the page has nothing this
    /// login goes into.
    ///
    /// A login that has a code, at a page that has no field for one, has the code offered
    /// to the person at the machine: see [`Core::offer_code`].
    pub async fn browser_fill(
        &self,
        id: &str,
        page: &str,
        fields: &[PageField],
        elsewhere: bool,
    ) -> Result<Vec<PageFill>> {
        let page = self.browser_page(page)?;
        let offered = self.fill_candidates(&[FillTarget::Url(page.to_owned())], "")?;
        if !elsewhere && !offered.iter().any(|candidate| candidate.id == id) {
            return Err(Error::NotFound(id.to_owned()));
        }
        let credential = self.fill_credential(id, None).await?;
        let has = Has {
            username: !credential.username.is_empty(),
            password: !credential.password.is_empty(),
            code: credential.code.is_some(),
        };
        let plan = browser::plan(fields, has);
        // A code that the page has no field for is not lost: the page after this one asks
        // for it as often as not. It is offered to the person where whoever holds the
        // vault shows it. One that went into the page is not offered any longer.
        if has.code {
            if plan.iter().any(|(_, part)| *part == Part::Code) {
                self.code_was_given(id);
            } else {
                // Beside the fields the login went into, where the extension said where
                // on the screen they are: that is where the person is looking.
                let filled = plan
                    .iter()
                    .filter_map(|(field, _)| fields.iter().find(|one| one.field == *field)?.screen);
                self.offer_code(id, browser::ScreenBox::around(filled));
            }
        }
        Ok(plan
            .into_iter()
            .map(|(field, part)| PageFill {
                field,
                value: match part {
                    Part::Username => credential.username.clone(),
                    Part::Password => credential.password.clone(),
                    Part::Code => credential.code.clone().unwrap_or_default(),
                },
            })
            .collect())
    }

    /// The page a browser's extension asks about, if it is answered at all.
    fn browser_page<'a>(&self, page: &'a str) -> Result<&'a str> {
        if !self.settings().browser {
            return Err(Error::InvalidInput(
                "the browser extension is turned off in the settings".into(),
            ));
        }
        browser::web_page(page).ok_or_else(|| {
            Error::InvalidInput("logins are offered to the pages of websites only".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::tests::{account_on_disk, keys_of};
    use crate::{
        CalledBy, Core, Error, FillCandidate, FillTarget, FillWanted, ItemKind, NewItem, PageField,
        PageFill, PageLogin, PageLogins, Paths, UriInput, UriMatch, store, write,
    };

    const CLASSIC: &str =
        include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");

    /// The logins that are kept for tests of filling in, as they are before they are
    /// encrypted. The apps' tests put the same ones into their vaults, from the file.
    fn logins() -> Vec<(NewItem, &'static str, bool)> {
        let login = |name: &str, username: Option<&str>, password: Option<&str>| {
            let mut new = NewItem::named(ItemKind::Login, name);
            new.username = username.map(str::to_owned);
            new.password = password.map(str::to_owned);
            new
        };
        let matched = |uri: &str, matching| UriInput {
            uri: uri.to_owned(),
            matching,
        };

        let mut example = login("Example", Some("me@example.com"), Some("example-password"));
        example.uris = vec!["https://www.example.com/login".into()];
        example.totp = Some("JBSWY3DPEHPK3PXP".into());
        let mut admin = login("Example Admin", Some("admin"), Some("admin-password"));
        admin.uris = vec![matched("https://admin.example.com", UriMatch::Host)];
        let mut guarded = login(
            "Guarded",
            Some("guarded@example.org"),
            Some("guarded-password"),
        );
        guarded.uris = vec!["example.org".into()];
        guarded.reprompt = true;
        let mut old = login("Old Example", Some("old@example.com"), Some("old-password"));
        old.uris = vec!["https://example.com".into()];
        let mut nameless = login("Router", None, Some("router-password"));
        nameless.uris = vec![matched("http://192.168.1.1", UriMatch::Default)];
        vec![
            (example, "f1110000-0000-4000-8000-000000000001", false),
            (admin, "f1110000-0000-4000-8000-000000000002", false),
            (guarded, "f1110000-0000-4000-8000-000000000003", false),
            (old, "f1110000-0000-4000-8000-000000000004", true),
            (nameless, "f1110000-0000-4000-8000-000000000005", false),
        ]
    }

    /// The file the logins are kept in, encrypted for the vault of the vector. Run with
    /// `NW_UPDATE_VECTORS=1` to make it anew.
    fn kept() -> Vec<Value> {
        let file =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/fill-logins.json");
        if std::env::var_os("NW_UPDATE_VECTORS").is_some() {
            let keys = keys_of(CLASSIC);
            let crypto = keys.for_item(None, None).unwrap();
            let encrypted: Vec<Value> = logins()
                .iter()
                .map(|(new, id, trashed)| {
                    let mut cipher = write::new_item(new, &crypto, None, "user").unwrap();
                    cipher["id"] = json!(id);
                    cipher["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
                    if *trashed {
                        cipher["deletedDate"] = json!("2026-02-03T04:05:06.000Z");
                    }
                    cipher
                })
                .collect();
            let kept = json!({
                "about": "Logins for the vault of v1-pbkdf2-password.json, for tests of \
                          filling them in. Their passwords guard nothing.",
                "encrypted": encrypted,
            });
            let mut text = serde_json::to_string_pretty(&kept).unwrap();
            text.push('\n');
            std::fs::write(&file, text).unwrap();
        }
        let kept: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        kept["encrypted"].as_array().unwrap().clone()
    }

    /// A core over the vector's vault with the kept logins in it and these groups of
    /// equivalent domains, unlocked.
    async fn core_with(domains: Value) -> (tempfile::TempDir, Core, String) {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let mut cache = store::load_vault(&paths).unwrap().unwrap();
        cache.data["ciphers"].as_array_mut().unwrap().extend(kept());
        cache.data["domains"] = domains;
        store::save_vault(&paths, &cache).unwrap();
        let core = Core::open(paths).unwrap();
        core.unlock(&password).await.unwrap();
        (directory, core, password)
    }

    fn names(candidates: &[FillCandidate]) -> Vec<&str> {
        candidates.iter().map(|it| it.name.as_str()).collect()
    }

    fn url(address: &str) -> FillTarget {
        FillTarget::Url(address.to_owned())
    }

    #[tokio::test]
    async fn the_logins_for_a_page_are_offered_by_name_and_the_rest_can_be_looked_for() {
        let (_directory, core, _) = core_with(json!(null)).await;

        // By domain, which is what an address goes by that says nothing else. The login in
        // the trash is for the same site, and is not offered.
        let offered = core
            .fill_candidates(&[url("https://example.com/")], "")
            .unwrap();
        assert_eq!(names(&offered), ["Example"]);
        assert_eq!(
            offered[0],
            FillCandidate {
                id: "f1110000-0000-4000-8000-000000000001".into(),
                name: "Example".into(),
                username: Some("me@example.com".into()),
                has_password: true,
                has_code: true,
                reprompt: false,
            }
        );
        // By host, the login for the admin pages is for them only.
        let offered = core
            .fill_candidates(&[url("https://admin.example.com/users")], "")
            .unwrap();
        assert_eq!(names(&offered), ["Example", "Example Admin"]);
        // An app says which domain it belongs to.
        let offered = core
            .fill_candidates(&[FillTarget::Domain("example.org".into())], "")
            .unwrap();
        assert_eq!(names(&offered), ["Guarded"]);
        assert!(offered[0].reprompt && !offered[0].has_code);
        // A login with a password and no username is one to offer.
        let offered = core
            .fill_candidates(&[url("http://192.168.1.1/login")], "")
            .unwrap();
        assert_eq!(names(&offered), ["Router"]);
        assert_eq!(offered[0].username, None);
        // Nothing is for a site there is no login for, and nothing for nothing.
        assert!(
            core.fill_candidates(&[url("https://example.net")], "")
                .unwrap()
                .is_empty()
        );
        assert!(core.fill_candidates(&[], "").unwrap().is_empty());

        // Looked for, a login is found anywhere in the vault, whatever asks: by its name,
        // its username or an address, and never in the trash. The vector's own logins have
        // no addresses, and are found like any other.
        let found = core
            .fill_candidates(&[url("https://example.net")], " EXAMPLE ")
            .unwrap();
        assert_eq!(
            names(&found),
            [
                "Attachment v0",
                "Attachment v1",
                "Attachment v2",
                "Example",
                "Example Admin",
                "Guarded",
                "Keyed Login",
                "Keyless Login",
            ]
        );
        let found = core.fill_candidates(&[], "192.168").unwrap();
        assert_eq!(names(&found), ["Router"]);
        assert!(core.fill_candidates(&[], "old@").unwrap().is_empty());

        // Locked, nothing is offered, and that is said.
        core.lock();
        assert!(matches!(
            core.fill_candidates(&[url("https://example.com")], ""),
            Err(Error::Locked)
        ));
        assert!(matches!(core.fill_identities(), Err(Error::Locked)));
    }

    #[tokio::test]
    async fn domains_the_account_says_are_one_anothers_share_their_logins() {
        let (_directory, core, _) = core_with(json!({
            "equivalentDomains": [["example.com", "example.net"]],
            "globalEquivalentDomains": [
                {"type": 7, "domains": ["example.org", "example.io"], "excluded": false},
            ],
        }))
        .await;
        let offered = core
            .fill_candidates(&[url("https://login.example.net")], "")
            .unwrap();
        assert_eq!(names(&offered), ["Example"]);
        let offered = core
            .fill_candidates(&[url("https://example.io")], "")
            .unwrap();
        assert_eq!(names(&offered), ["Guarded"]);
    }

    #[tokio::test]
    async fn the_system_is_told_of_every_login_with_a_username_and_a_password() {
        let (_directory, core, _) = core_with(json!(null)).await;
        let told: Vec<(String, FillTarget, bool)> = core
            .fill_identities()
            .unwrap()
            .into_iter()
            .map(|it| (it.username, it.service, it.has_code))
            .collect();
        let domain = |name: &str| FillTarget::Domain(name.to_owned());
        // By name. The router's login has no username, the old one is in the trash, and
        // the vector's own have no address to belong to.
        assert_eq!(
            told,
            [
                ("me@example.com".to_owned(), domain("www.example.com"), true),
                ("admin".to_owned(), domain("admin.example.com"), false),
                (
                    "guarded@example.org".to_owned(),
                    domain("example.org"),
                    false
                ),
            ]
        );
    }

    #[tokio::test]
    async fn a_login_is_given_whole_and_one_that_asks_for_the_password_only_with_it() {
        let (_directory, core, password) = core_with(json!(null)).await;

        let given = core
            .fill_credential("f1110000-0000-4000-8000-000000000001", None)
            .await
            .unwrap();
        assert_eq!(given.username, "me@example.com");
        assert_eq!(given.password, "example-password");
        // The code is the one for now, which the authenticator's own tests check.
        let code = given.code.clone().unwrap();
        assert!(
            code.len() == 6 && code.chars().all(|it| it.is_ascii_digit()),
            "{code}"
        );
        // No key, no code, and no username is an empty one.
        let given = core
            .fill_credential("f1110000-0000-4000-8000-000000000005", None)
            .await
            .unwrap();
        assert_eq!(
            (given.username.as_str(), given.password.as_str()),
            ("", "router-password")
        );
        assert!(given.code.is_none());

        // The one that asks for the master password again.
        const GUARDED: &str = "f1110000-0000-4000-8000-000000000003";
        assert!(matches!(
            core.fill_credential(GUARDED, None).await,
            Err(Error::PasswordRequired)
        ));
        assert!(matches!(
            core.fill_credential(GUARDED, Some("not the password"))
                .await,
            Err(Error::WrongPassword)
        ));
        let given = core
            .fill_credential(GUARDED, Some(&password))
            .await
            .unwrap();
        assert_eq!(given.password, "guarded-password");

        // Nothing from the trash, nothing that is not there, and nothing while the vault
        // is locked.
        for id in ["f1110000-0000-4000-8000-000000000004", "no such item"] {
            assert!(matches!(
                core.fill_credential(id, None).await,
                Err(Error::NotFound(_))
            ));
        }
        core.lock();
        assert!(matches!(
            core.fill_credential("f1110000-0000-4000-8000-000000000001", None)
                .await,
            Err(Error::Locked)
        ));
    }

    /// A page with a field for a name and one for a password, as a browser's extension
    /// says what it found.
    fn login_page() -> Vec<PageField> {
        let field = |field, kind: &str| PageField {
            field,
            kind: kind.to_owned(),
            shown: true,
            editable: true,
            ..PageField::default()
        };
        vec![field(3, "email"), field(8, "password")]
    }

    fn answers_browsers(core: &Core, answers: bool) {
        let mut settings = core.settings();
        settings.browser = answers;
        core.set_settings(settings).unwrap();
    }

    fn told(answer: &PageLogins) -> Vec<(&str, bool)> {
        answer
            .logins
            .iter()
            .map(|login| (login.name.as_str(), login.here))
            .collect()
    }

    #[tokio::test]
    async fn a_browser_is_told_the_logins_for_its_page_and_others_only_when_they_are_looked_for() {
        let (_directory, core, _) = core_with(json!(null)).await;
        const PAGE: &str = "https://www.example.com/login?next=%2Faccount";

        // Not until the settings say that browsers are answered.
        assert!(!core.settings().browser);
        for refused in [
            core.browser_logins(PAGE, "", CalledBy::Page, false)
                .map(|_| ()),
            core.browser_logins(PAGE, "example", CalledBy::Page, false)
                .map(|_| ()),
            core.browser_fill(
                "f1110000-0000-4000-8000-000000000001",
                PAGE,
                &login_page(),
                false,
            )
            .await
            .map(|_| ()),
        ] {
            assert!(
                matches!(&refused, Err(Error::InvalidInput(said)) if said.contains("turned off")),
                "{refused:?}"
            );
        }

        answers_browsers(&core, true);
        // With nothing looked for: the logins for the page, each said to be for it.
        let here = core
            .browser_logins(PAGE, "", CalledBy::Page, false)
            .unwrap();
        assert_eq!(told(&here), [("Example", true)]);
        assert_eq!(
            here.logins[0],
            PageLogin {
                id: "f1110000-0000-4000-8000-000000000001".into(),
                name: "Example".into(),
                username: Some("me@example.com".into()),
                reprompt: false,
                here: true,
            }
        );
        assert_eq!(
            told(
                &core
                    .browser_logins("https://admin.example.com/", " ", CalledBy::Page, false)
                    .unwrap()
            ),
            [("Example", true), ("Example Admin", true)]
        );
        assert_eq!(
            told(
                &core
                    .browser_logins("https://example.net/", "", CalledBy::Page, false)
                    .unwrap()
            ),
            []
        );
        // Looked for by name, the logins anywhere in the vault that have it, each said to
        // be for this page or not.
        assert_eq!(
            told(
                &core
                    .browser_logins(PAGE, "me@example.com", CalledBy::Page, false)
                    .unwrap()
            ),
            [("Example", true)]
        );
        assert_eq!(
            told(
                &core
                    .browser_logins(PAGE, "Example Admin", CalledBy::Page, false)
                    .unwrap()
            ),
            [("Example Admin", false)]
        );
        assert_eq!(
            told(
                &core
                    .browser_logins(
                        "https://admin.example.com/",
                        " example admin ",
                        CalledBy::Page,
                        false
                    )
                    .unwrap()
            ),
            [("Example Admin", true)]
        );
        // What is in the trash is not found, whatever it is called.
        assert_eq!(
            told(
                &core
                    .browser_logins(PAGE, "old example", CalledBy::Page, false)
                    .unwrap()
            ),
            []
        );
        assert_eq!(
            told(
                &core
                    .browser_logins("https://example.net/", "ROUTER", CalledBy::Page, false)
                    .unwrap()
            ),
            [("Router", false)]
        );
        assert_eq!(
            told(
                &core
                    .browser_logins(PAGE, "no such login", CalledBy::Page, false)
                    .unwrap()
            ),
            []
        );
        // The one that asks for the master password again says so.
        let found = core
            .browser_logins(PAGE, "guarded", CalledBy::Page, false)
            .unwrap();
        assert!(found.logins[0].reprompt && !found.logins[0].here);
        // What a browser shows that is not a website's page is told nothing, whatever
        // it is called, and whatever is looked for there.
        for other in [
            "example.com",
            "chrome://settings/passwords",
            "file:///Users/somebody/example.com.html",
            "about:blank",
            "",
        ] {
            for search in ["", "example"] {
                assert!(
                    matches!(
                        core.browser_logins(other, search, CalledBy::Page, false),
                        Err(Error::InvalidInput(_))
                    ),
                    "{other}"
                );
            }
        }
        // Nothing while the vault is locked.
        core.lock();
        assert!(matches!(
            core.browser_logins(PAGE, "", CalledBy::Page, false),
            Err(Error::Locked)
        ));
        assert!(matches!(
            core.browser_logins(PAGE, "exam", CalledBy::Page, false),
            Err(Error::Locked)
        ));
    }

    #[tokio::test]
    async fn the_only_login_for_a_page_is_filled_in_at_once_where_the_browser_called() {
        let (_directory, core, _) = core_with(json!(null)).await;
        answers_browsers(&core, true);
        const EXAMPLE: &str = "f1110000-0000-4000-8000-000000000001";
        const PAGE: &str = "https://example.com/login";
        let at_once = |page: &str, search: &str, called: CalledBy, filled_before: bool| {
            core.browser_logins(page, search, called, filled_before)
                .unwrap()
                .at_once
        };

        // It is so as the settings start out: one login for the page, and it is the one.
        assert!(core.settings().browser_fills_at_once);
        assert_eq!(
            at_once(PAGE, "", CalledBy::Browser, false).as_deref(),
            Some(EXAMPLE)
        );
        // Not where the extension was called from inside the page, and the login is listed
        // there to be chosen.
        let inside = core
            .browser_logins(PAGE, "", CalledBy::Page, false)
            .unwrap();
        assert_eq!(told(&inside), [("Example", true)]);
        assert_eq!(inside.at_once, None);
        // And not where the page was filled in at once before: the person chooses another.
        assert_eq!(at_once(PAGE, "", CalledBy::Browser, true), None);
        // Not where there is a choice, and not where there is nothing.
        assert_eq!(
            at_once("https://admin.example.com/", "", CalledBy::Browser, false),
            None
        );
        assert_eq!(
            at_once("https://example.net/", "", CalledBy::Browser, false),
            None
        );
        // Not what was looked for by name, even where one login is all that is found, and
        // it is for this page.
        let found = core
            .browser_logins(PAGE, "me@example.com", CalledBy::Browser, false)
            .unwrap();
        assert_eq!(told(&found), [("Example", true)]);
        assert_eq!(found.at_once, None);
        // Not one that asks for the master password again: it is not given at all.
        let guarded = core
            .browser_logins("https://example.org/", "", CalledBy::Browser, false)
            .unwrap();
        assert_eq!(told(&guarded), [("Guarded", true)]);
        assert_eq!(guarded.at_once, None);

        // And not where the settings say that a login is always to be chosen.
        let mut settings = core.settings();
        settings.browser_fills_at_once = false;
        core.set_settings(settings).unwrap();
        let chosen = core
            .browser_logins(PAGE, "", CalledBy::Browser, false)
            .unwrap();
        assert_eq!(told(&chosen), [("Example", true)]);
        assert_eq!(chosen.at_once, None);
    }

    #[tokio::test]
    async fn a_browser_is_given_what_goes_into_the_page_for_a_login_that_belongs_there() {
        let (_directory, core, password) = core_with(json!(null)).await;
        answers_browsers(&core, true);
        const EXAMPLE: &str = "f1110000-0000-4000-8000-000000000001";
        const ADMIN: &str = "f1110000-0000-4000-8000-000000000002";
        const PAGE: &str = "https://example.com/login";
        let given = |fills: Vec<PageFill>| -> Vec<(u32, String)> {
            fills
                .iter()
                .map(|fill| (fill.field, fill.value.clone()))
                .collect()
        };

        // The name and the password, each for the field that is its own.
        let fills = core
            .browser_fill(EXAMPLE, PAGE, &login_page(), false)
            .await
            .unwrap();
        assert_eq!(
            given(fills),
            [
                (3, "me@example.com".to_owned()),
                (8, "example-password".to_owned())
            ]
        );
        // The login has a code and the page no field for one. With nobody to show it to
        // the person, as where the command line holds the vault, nothing comes of that.
        assert_eq!(core.take_code_offered(), None);
        // An app shows it, and is told which login's code to offer. The page did not say
        // where its fields are, so nothing is said of where to show it.
        core.set_shows_codes(true);
        core.browser_fill(EXAMPLE, PAGE, &login_page(), false)
            .await
            .unwrap();
        let offered = core.take_code_offered().unwrap();
        assert_eq!((offered.item.as_str(), offered.near), (EXAMPLE, None));
        assert_eq!(core.take_code_given(), None);
        // Where the page says where its fields are on the screen, the code is to be
        // shown beside the ones the login went into, and no others.
        let at = |x, y, width, height| {
            Some(crate::ScreenBox {
                x,
                y,
                width,
                height,
            })
        };
        let mut placed = login_page();
        placed[0].screen = at(700, 300, 200, 24);
        placed[1].screen = at(700, 340, 220, 24);
        placed.push(PageField {
            field: 9,
            kind: "search".into(),
            shown: true,
            editable: true,
            screen: at(40, 20, 300, 24),
            ..PageField::default()
        });
        core.browser_fill(EXAMPLE, PAGE, &placed, false)
            .await
            .unwrap();
        assert_eq!(
            core.take_code_offered().unwrap().near,
            at(700, 300, 220, 64)
        );
        // A page that asks for the code is given the code, and nothing else of the login.
        let mut code_page = login_page();
        code_page.truncate(1);
        code_page[0].kind = "text".into();
        code_page[0].autocomplete = "one-time-code".into();
        let fills = given(
            core.browser_fill(EXAMPLE, PAGE, &code_page, false)
                .await
                .unwrap(),
        );
        assert_eq!(fills.len(), 1);
        assert_eq!(fills[0].0, 3);
        assert!(fills[0].1.len() == 6 && fills[0].1.chars().all(|it| it.is_ascii_digit()));
        // The code went into the page, so it is not offered, and one that was being
        // offered is not any more.
        assert_eq!(core.take_code_offered(), None);
        assert_eq!(core.take_code_given().as_deref(), Some(EXAMPLE));
        core.browser_fill(EXAMPLE, PAGE, &login_page(), false)
            .await
            .unwrap();
        core.browser_fill(EXAMPLE, PAGE, &code_page, false)
            .await
            .unwrap();
        assert_eq!(core.take_code_offered(), None);
        assert_eq!(core.take_code_given().as_deref(), Some(EXAMPLE));
        // A login without a code has none to offer, wherever it is filled in.
        core.browser_fill(ADMIN, "https://admin.example.com/", &login_page(), false)
            .await
            .unwrap();
        assert_eq!(core.take_code_offered(), None);
        assert_eq!(core.take_code_given(), None);
        // What fills logins in for the system says what it filled one in for: with the
        // name and the password, the code is offered, and with the code it is not.
        core.note_filled(EXAMPLE, FillWanted::Password);
        assert_eq!(
            core.take_code_offered()
                .map(|offered| offered.item)
                .as_deref(),
            Some(EXAMPLE)
        );
        core.note_filled(ADMIN, FillWanted::Password);
        core.note_filled("no such item", FillWanted::Password);
        assert_eq!(core.take_code_offered(), None);
        core.note_filled(EXAMPLE, FillWanted::Password);
        core.note_filled(EXAMPLE, FillWanted::Code);
        assert_eq!(core.take_code_offered(), None);
        assert_eq!(core.take_code_given().as_deref(), Some(EXAMPLE));
        // And a vault that is locked offers nothing.
        core.note_filled(EXAMPLE, FillWanted::Password);
        core.lock();
        assert_eq!(core.take_code_offered(), None);
        core.unlock(&password).await.unwrap();
        // A page with nothing to fill in is given nothing, which is an answer.
        assert!(
            core.browser_fill(EXAMPLE, PAGE, &[], false)
                .await
                .unwrap()
                .is_empty()
        );

        // A login is given at a page it belongs to. Named at another, with nothing said
        // of the person having been asked, it is not found there, as one that is not in
        // the vault is not.
        const ELSEWHERE: [(&str, &str); 3] = [
            (EXAMPLE, "https://example.net/login"),
            (EXAMPLE, "https://example.com.evil.example/login"),
            (ADMIN, PAGE),
        ];
        for (id, page) in ELSEWHERE.into_iter().chain([
            ("f1110000-0000-4000-8000-000000000004", PAGE),
            ("no such item", PAGE),
        ]) {
            assert!(
                matches!(
                    core.browser_fill(id, page, &login_page(), false).await,
                    Err(Error::NotFound(_))
                ),
                "{id} at {page}"
            );
        }
        // Where the person was asked and chose it all the same, it is given there.
        for (id, page) in ELSEWHERE {
            let fills = core
                .browser_fill(id, page, &login_page(), true)
                .await
                .unwrap();
            assert_eq!(fills.len(), 2, "{id} at {page}");
        }
        assert_eq!(
            given(
                core.browser_fill(ADMIN, PAGE, &login_page(), true)
                    .await
                    .unwrap()
            )[1]
            .1,
            "admin-password"
        );
        // Having been asked does not bring back what is in the trash, or make a login of
        // what is not in the vault, or a page of what is not one.
        for id in ["f1110000-0000-4000-8000-000000000004", "no such item"] {
            assert!(matches!(
                core.browser_fill(id, PAGE, &login_page(), true).await,
                Err(Error::NotFound(_))
            ));
        }
        assert!(matches!(
            core.browser_fill(EXAMPLE, "chrome://settings/", &login_page(), true)
                .await,
            Err(Error::InvalidInput(_))
        ));

        // One that asks for the master password again gives nothing here, asked or not: a
        // browser is not where the master password is typed.
        for elsewhere in [false, true] {
            assert!(matches!(
                core.browser_fill(
                    "f1110000-0000-4000-8000-000000000003",
                    "https://example.org/",
                    &login_page(),
                    elsewhere
                )
                .await,
                Err(Error::PasswordRequired)
            ));
        }

        // Turned off again, nothing is given.
        answers_browsers(&core, false);
        for elsewhere in [false, true] {
            assert!(matches!(
                core.browser_fill(EXAMPLE, PAGE, &login_page(), elsewhere)
                    .await,
                Err(Error::InvalidInput(_))
            ));
        }
    }
}
