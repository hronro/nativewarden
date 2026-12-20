//! Autofill, auto-type, and browser extension login lookup and credential retrieval.
//! Matching rules live in [`crate::autofill`] and [`crate::browser`].

use super::Core;
use crate::{
    autofill::{self, FillCandidate, FillCredential, FillIdentity, FillTarget},
    autotype,
    browser::{
        self, CalledBy, ClosedFrame, Has, PageFill, PageFilling, PageFrame, PageLogin, PageLogins,
        Part,
    },
    error::{Error, Result},
    store::unix_now,
    totp,
};

impl Core {
    /// Returns matching logins sorted by name.
    ///
    /// When `search` is empty, matches logins against `targets` (URLs or domains). Otherwise,
    /// searches all non-trashed logins by name, username, or URI.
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

    /// Returns logins matching a desktop window title for auto-type (see [`crate::autotype`]).
    ///
    /// When `search` is empty, matches logins with `apptitle://` URIs for `title`. Otherwise,
    /// searches all non-trashed logins by name, username, or URI.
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

    /// Returns non-secret credential identities (service + username) for OS QuickType/AutoFill
    /// suggestions. Does not reset the vault auto-lock timer.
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

    /// Retrieves username, password, and current TOTP code for the non-trashed login with `id`.
    ///
    /// Items requiring master password reprompt return [`Error::PasswordRequired`] if `password`
    /// is `None`, or [`Error::WrongPassword`] if verification fails.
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
            // Still return username/password if the TOTP secret is malformed.
            code: login
                .totp
                .as_deref()
                .filter(|key| !key.is_empty())
                .and_then(|key| totp::code(key, unix_now()).ok()),
        })
    }

    /// Returns matching logins for the browser extension on `page`.
    ///
    /// When `search` is empty, returns only logins matching `page`. Otherwise, searches the
    /// vault (capped at [`browser::MOST_FOUND`]) and tags each result with whether it matches
    /// `page`. Sets `at_once` when a single match should auto-fill immediately
    /// (see [`browser::at_once`]).
    ///
    /// Requires browser extension integration to be enabled in settings and `page` to be an
    /// HTTP/HTTPS web page.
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

    /// Computes field fill instructions for the browser extension using the selected login `id`
    /// and the frames the extension read on the page (see [`crate::browser`]).
    ///
    /// Logins that do not match `page`, the tab's address, require `elsewhere == true`
    /// (confirming the user explicitly approved cross-domain fill); otherwise returns
    /// [`Error::NotFound`]. Items requiring master password reprompt return
    /// [`Error::PasswordRequired`], since the master password is never entered in a browser.
    ///
    /// The login goes into one frame, and only into a frame whose own address it matches, or
    /// with `elsewhere`, into one with the tab's origin: a page cannot have a login for its
    /// website filled into a frame from another. A sandboxed frame is never filled.
    ///
    /// When no frame takes the login's password and one of the `closed` frames, which the
    /// extension could not read, is visible and matches the login, nothing is filled and
    /// [`PageFilling::needs_access`] names that frame's origin. When nothing can be filled and a
    /// frame hides a password field, [`PageFilling::password_hidden`] says so.
    ///
    /// If the login has a TOTP key and the page has no TOTP input, offers the code via the
    /// desktop app (see [`Core::offer_code`]).
    pub async fn browser_fill(
        &self,
        id: &str,
        page: &str,
        frames: &[PageFrame],
        closed: &[ClosedFrame],
        elsewhere: bool,
    ) -> Result<PageFilling> {
        let page = self.browser_page(page)?;
        if !elsewhere && !self.offers_at(id, page)? {
            return Err(Error::NotFound(id.to_owned()));
        }
        let credential = self.fill_credential(id, None).await?;
        let has = Has {
            username: !credential.username.is_empty(),
            password: !credential.password.is_empty(),
            code: credential.code.is_some(),
        };
        let mut open = Vec::new();
        for frame in frames {
            let Some(address) = browser::frame_address(frame) else {
                continue;
            };
            let at_home = elsewhere
                && browser::origin_of(&address).is_some()
                && browser::origin_of(&address) == browser::origin_of(page);
            if at_home || self.offers_at(id, &address)? {
                open.push(frame);
            }
        }
        let chosen = browser::plan_frames(&open, has);
        let takes_the_password = chosen
            .as_ref()
            .is_some_and(|(_, plan)| plan.iter().any(|(_, part)| *part == Part::Password));
        if chosen.is_none() || (has.password && !takes_the_password) {
            for frame in closed.iter().filter(|frame| frame.shown) {
                let Some(address) = browser::web_page(&frame.page) else {
                    continue;
                };
                if self.offers_at(id, address)? {
                    return Ok(PageFilling {
                        needs_access: browser::origin_of(address),
                        ..PageFilling::default()
                    });
                }
            }
        }
        let (frame, plan) = chosen.unwrap_or_default();
        let fields = open
            .iter()
            .find(|one| one.frame == frame)
            .map_or(&[][..], |one| &one.fields[..]);
        // If the login has a TOTP key, dismiss any existing offer when filled into the page,
        // or offer the code in the desktop app when the page has no TOTP input yet.
        if has.code {
            if plan.iter().any(|(_, part)| *part == Part::Code) {
                self.code_was_given(id);
            } else {
                // Anchor the floating code offer near the filled inputs when coordinates exist.
                let filled = plan
                    .iter()
                    .filter_map(|(field, _)| fields.iter().find(|one| one.field == *field)?.screen);
                self.offer_code(id, browser::ScreenBox::around(filled));
            }
        }
        Ok(PageFilling {
            password_hidden: plan.is_empty()
                && open
                    .iter()
                    .any(|one| browser::hides_a_password(&one.fields)),
            fills: plan
                .into_iter()
                .map(|(field, part)| PageFill {
                    frame,
                    field,
                    value: match part {
                        Part::Username => credential.username.clone(),
                        Part::Password => credential.password.clone(),
                        Part::Code => credential.code.clone().unwrap_or_default(),
                    },
                })
                .collect(),
            needs_access: None,
        })
    }

    /// Returns whether the login `id` matches `address` by its URI matching rules, as the logins
    /// offered for a page do.
    fn offers_at(&self, id: &str, address: &str) -> Result<bool> {
        Ok(self
            .fill_candidates(&[FillTarget::Url(address.to_owned())], "")?
            .iter()
            .any(|candidate| candidate.id == id))
    }

    /// Validates that browser integration is enabled and `page` is an HTTP/HTTPS web page.
    pub(super) fn browser_page<'a>(&self, page: &'a str) -> Result<&'a str> {
        if !self.settings().browser {
            return Err(Error::InvalidInput(
                "browser extension integration is turned off in settings".into(),
            ));
        }
        browser::web_page(page)
            .ok_or_else(|| Error::InvalidInput("logins can only be filled on web pages".into()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::tests::{account_on_disk, keys_of};
    use crate::{
        CalledBy, ClosedFrame, Core, Error, FillCandidate, FillTarget, FillWanted, ItemKind,
        NewItem, PageField, PageFill, PageFrame, PageLogin, PageLogins, Paths, UriInput, UriMatch,
        browser, store, write,
    };

    const CLASSIC: &str =
        include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");

    /// Sample autofill logins in plaintext before encryption (shared with app tests via
    /// `tests/vectors/fill-logins.json`).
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

    /// Loads `tests/vectors/fill-logins.json` (regenerating it when `NW_UPDATE_VECTORS=1` is set).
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

    /// Opens an unlocked test core loaded with the sample autofill logins and `domains`.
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

        // Default domain matching (excluding trashed logins).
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
        // Host-matched login applies only to admin.example.com.
        let offered = core
            .fill_candidates(&[url("https://admin.example.com/users")], "")
            .unwrap();
        assert_eq!(names(&offered), ["Example", "Example Admin"]);
        // App domain target matching.
        let offered = core
            .fill_candidates(&[FillTarget::Domain("example.org".into())], "")
            .unwrap();
        assert_eq!(names(&offered), ["Guarded"]);
        assert!(offered[0].reprompt && !offered[0].has_code);
        // Password-only logins (no username) are still offered.
        let offered = core
            .fill_candidates(&[url("http://192.168.1.1/login")], "")
            .unwrap();
        assert_eq!(names(&offered), ["Router"]);
        assert_eq!(offered[0].username, None);
        // Unmatched domains and empty target lists return nothing.
        assert!(
            core.fill_candidates(&[url("https://example.net")], "")
                .unwrap()
                .is_empty()
        );
        assert!(core.fill_candidates(&[], "").unwrap().is_empty());

        // Search queries match vault-wide by name, username, or URI, excluding trash.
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

        // Locked vaults return Error::Locked.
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
        // Sorted by name; excludes the username-less router, trashed login, and URI-less logins.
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
        // TOTP code is computed for the current time (exact code tested in totp unit tests).
        let code = given.code.clone().unwrap();
        assert!(
            code.len() == 6 && code.chars().all(|it| it.is_ascii_digit()),
            "{code}"
        );
        // Missing TOTP produces None; missing username produces an empty string.
        let given = core
            .fill_credential("f1110000-0000-4000-8000-000000000005", None)
            .await
            .unwrap();
        assert_eq!(
            (given.username.as_str(), given.password.as_str()),
            ("", "router-password")
        );
        assert!(given.code.is_none());

        // Login requiring master password reprompt.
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

        // Reject trashed items, unknown IDs, and locked vaults.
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

    /// Builds a simple email + password form as reported by the browser extension.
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

    /// Asks what fills a login into `page` for a page without frames, the way the extension
    /// reports one: `fields` in the top frame, at `page`.
    async fn filled(
        core: &Core,
        id: &str,
        page: &str,
        fields: &[PageField],
        elsewhere: bool,
    ) -> crate::Result<Vec<PageFill>> {
        let top = PageFrame {
            frame: 0,
            page: page.to_owned(),
            origin: browser::origin_of(page).unwrap_or_else(|| "null".to_owned()),
            fields: fields.to_vec(),
        };
        core.browser_fill(id, page, &[top], &[], elsewhere)
            .await
            .map(|filling| filling.fills)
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

        // Rejected while browser integration is disabled.
        assert!(!core.settings().browser);
        for refused in [
            core.browser_logins(PAGE, "", CalledBy::Page, false)
                .map(|_| ()),
            core.browser_logins(PAGE, "example", CalledBy::Page, false)
                .map(|_| ()),
            filled(
                &core,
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
        // Empty search returns logins matching the current page, tagged with `here: true`.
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
        // Non-empty search returns vault-wide matches, tagging whether each belongs to `page`.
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
        // Trashed items are excluded from search results.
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
        // Reprompt flag is propagated to the browser listing.
        let found = core
            .browser_logins(PAGE, "guarded", CalledBy::Page, false)
            .unwrap();
        assert!(found.logins[0].reprompt && !found.logins[0].here);
        // Reject non-HTTP(S) URLs regardless of search query.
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
        // Locked vaults return Error::Locked.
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

        // Enabled by default: a single match fills immediately when invoked via toolbar/shortcut.
        assert!(core.settings().browser_fills_at_once);
        assert_eq!(
            at_once(PAGE, "", CalledBy::Browser, false).as_deref(),
            Some(EXAMPLE)
        );
        // Never auto-fill immediately when triggered from an in-page element.
        let inside = core
            .browser_logins(PAGE, "", CalledBy::Page, false)
            .unwrap();
        assert_eq!(told(&inside), [("Example", true)]);
        assert_eq!(inside.at_once, None);
        // Do not auto-fill immediately a second time on the same page.
        assert_eq!(at_once(PAGE, "", CalledBy::Browser, true), None);
        // Do not auto-fill when there are multiple matches or zero matches.
        assert_eq!(
            at_once("https://admin.example.com/", "", CalledBy::Browser, false),
            None
        );
        assert_eq!(
            at_once("https://example.net/", "", CalledBy::Browser, false),
            None
        );
        // Never auto-fill immediately during a search query.
        let found = core
            .browser_logins(PAGE, "me@example.com", CalledBy::Browser, false)
            .unwrap();
        assert_eq!(told(&found), [("Example", true)]);
        assert_eq!(found.at_once, None);
        // Never auto-fill logins requiring master password reprompt.
        let guarded = core
            .browser_logins("https://example.org/", "", CalledBy::Browser, false)
            .unwrap();
        assert_eq!(told(&guarded), [("Guarded", true)]);
        assert_eq!(guarded.at_once, None);

        // Disabled when `browser_fills_at_once` is turned off.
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

        // Fills username and password into their matching fields.
        let fills = filled(&core, EXAMPLE, PAGE, &login_page(), false)
            .await
            .unwrap();
        assert_eq!(
            given(fills),
            [
                (3, "me@example.com".to_owned()),
                (8, "example-password".to_owned())
            ]
        );
        // No floating TOTP offer is queued when `shows_offers` is false (headless CLI agent).
        assert_eq!(core.take_code_offered(), None);
        // When a desktop app handles offers, filling a TOTP login queues a code offer.
        core.set_shows_offers(true);
        filled(&core, EXAMPLE, PAGE, &login_page(), false)
            .await
            .unwrap();
        let offered = core.take_code_offered().unwrap();
        assert_eq!((offered.item.as_str(), offered.near), (EXAMPLE, None));
        assert_eq!(core.take_code_given(), None);
        // Bounding box covers only the fields that were actually filled.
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
        filled(&core, EXAMPLE, PAGE, &placed, false).await.unwrap();
        assert_eq!(
            core.take_code_offered().unwrap().near,
            at(700, 300, 220, 64)
        );
        // A one-time-code field receives only the TOTP code.
        let mut code_page = login_page();
        code_page.truncate(1);
        code_page[0].kind = "text".into();
        code_page[0].autocomplete = "one-time-code".into();
        let fills = given(
            filled(&core, EXAMPLE, PAGE, &code_page, false)
                .await
                .unwrap(),
        );
        assert_eq!(fills.len(), 1);
        assert_eq!(fills[0].0, 3);
        assert!(fills[0].1.len() == 6 && fills[0].1.chars().all(|it| it.is_ascii_digit()));
        // Filling the TOTP code directly suppresses and clears any pending code offer.
        assert_eq!(core.take_code_offered(), None);
        assert_eq!(core.take_code_given().as_deref(), Some(EXAMPLE));
        filled(&core, EXAMPLE, PAGE, &login_page(), false)
            .await
            .unwrap();
        filled(&core, EXAMPLE, PAGE, &code_page, false)
            .await
            .unwrap();
        assert_eq!(core.take_code_offered(), None);
        assert_eq!(core.take_code_given().as_deref(), Some(EXAMPLE));
        // Logins without a TOTP key never queue a code offer.
        filled(
            &core,
            ADMIN,
            "https://admin.example.com/",
            &login_page(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(core.take_code_offered(), None);
        assert_eq!(core.take_code_given(), None);
        // OS AutoFill notifications offer the TOTP code on password fill and dismiss on code fill.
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
        // Locking clears any pending code offer.
        core.note_filled(EXAMPLE, FillWanted::Password);
        core.lock();
        assert_eq!(core.take_code_offered(), None);
        core.unlock(&password).await.unwrap();
        // Pages with no matching inputs succeed with an empty fill list.
        assert!(
            filled(&core, EXAMPLE, PAGE, &[], false)
                .await
                .unwrap()
                .is_empty()
        );

        // Cross-domain fills are rejected as NotFound unless `elsewhere` is true.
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
                    filled(&core, id, page, &login_page(), false).await,
                    Err(Error::NotFound(_))
                ),
                "{id} at {page}"
            );
        }
        // Cross-domain fills succeed when explicitly confirmed (`elsewhere: true`).
        for (id, page) in ELSEWHERE {
            let fills = filled(&core, id, page, &login_page(), true).await.unwrap();
            assert_eq!(fills.len(), 2, "{id} at {page}");
        }
        assert_eq!(
            given(
                filled(&core, ADMIN, PAGE, &login_page(), true)
                    .await
                    .unwrap()
            )[1]
            .1,
            "admin-password"
        );
        // `elsewhere: true` still rejects trashed items, unknown IDs, and non-HTTP(S) pages.
        for id in ["f1110000-0000-4000-8000-000000000004", "no such item"] {
            assert!(matches!(
                filled(&core, id, PAGE, &login_page(), true).await,
                Err(Error::NotFound(_))
            ));
        }
        assert!(matches!(
            filled(&core, EXAMPLE, "chrome://settings/", &login_page(), true).await,
            Err(Error::InvalidInput(_))
        ));

        // Logins requiring master password reprompt are never filled in the browser.
        for elsewhere in [false, true] {
            assert!(matches!(
                filled(
                    &core,
                    "f1110000-0000-4000-8000-000000000003",
                    "https://example.org/",
                    &login_page(),
                    elsewhere
                )
                .await,
                Err(Error::PasswordRequired)
            ));
        }

        // Rejected again once browser integration is turned off.
        answers_browsers(&core, false);
        for elsewhere in [false, true] {
            assert!(matches!(
                filled(&core, EXAMPLE, PAGE, &login_page(), elsewhere).await,
                Err(Error::InvalidInput(_))
            ));
        }
    }

    #[tokio::test]
    async fn a_login_goes_only_into_a_frame_of_its_own_website() {
        let (_directory, core, _) = core_with(json!(null)).await;
        answers_browsers(&core, true);
        // "Example" matches example.com and its subdomains; "Example Admin" only admin.example.com.
        const EXAMPLE: &str = "f1110000-0000-4000-8000-000000000001";
        const ADMIN: &str = "f1110000-0000-4000-8000-000000000002";
        const PAGE: &str = "https://www.example.com/";
        let frame = |frame: u64, page: &str, fields: Vec<PageField>| PageFrame {
            frame,
            page: page.to_owned(),
            origin: browser::origin_of(page).unwrap_or_else(|| "null".to_owned()),
            fields,
        };
        let put = |filling: &crate::PageFilling| -> Vec<(u64, u32, String)> {
            filling
                .fills
                .iter()
                .map(|fill| (fill.frame, fill.field, fill.value.clone()))
                .collect()
        };
        let both = |frame| {
            vec![
                (frame, 3, "me@example.com".to_owned()),
                (frame, 8, "example-password".to_owned()),
            ]
        };

        // A login form in a frame from the login's website is filled there, not in the top frame.
        let frames = [
            frame(0, PAGE, vec![]),
            frame(12, "https://login.example.com/signin", login_page()),
        ];
        let filling = core
            .browser_fill(EXAMPLE, PAGE, &frames, &[], false)
            .await
            .unwrap();
        assert_eq!(put(&filling), both(12));
        assert!(filling.needs_access.is_none() && !filling.password_hidden);

        // A frame from another website is never filled, even when the top frame has nothing, and
        // even with a cross-site fill confirmed for the page.
        let frames = [
            frame(0, PAGE, vec![]),
            frame(5, "https://evil.example/login", login_page()),
        ];
        for elsewhere in [false, true] {
            let filling = core
                .browser_fill(EXAMPLE, PAGE, &frames, &[], elsewhere)
                .await
                .unwrap();
            assert_eq!(put(&filling), [], "{elsewhere}");
        }
        // Nor is a sandboxed frame, or one whose address and origin disagree.
        for origin in ["null", "https://evil.example"] {
            let mut sandboxed = frame(6, "https://login.example.com/", login_page());
            sandboxed.origin = origin.to_owned();
            let filling = core
                .browser_fill(EXAMPLE, PAGE, &[sandboxed], &[], false)
                .await
                .unwrap();
            assert_eq!(put(&filling), [], "{origin}");
        }
        // A frame without an address of its own is matched by its origin.
        let blank = PageFrame {
            origin: "https://www.example.com".to_owned(),
            ..frame(9, "about:blank", login_page())
        };
        assert_eq!(
            put(&core
                .browser_fill(EXAMPLE, PAGE, &[blank], &[], false)
                .await
                .unwrap()),
            both(9)
        );

        // With a cross-site fill confirmed, the tab's own origin is filled, but not another of
        // its website's origins that the login does not match.
        let frames = [
            frame(0, PAGE, login_page()),
            frame(4, "https://shop.example.com/", login_page()),
        ];
        let filling = core
            .browser_fill(ADMIN, PAGE, &frames, &[], true)
            .await
            .unwrap();
        assert_eq!(
            put(&filling)
                .iter()
                .map(|(frame, field, _)| (*frame, *field))
                .collect::<Vec<_>>(),
            [(0, 3), (0, 8)]
        );
        let filling = core
            .browser_fill(ADMIN, PAGE, &frames[1..], &[], true)
            .await
            .unwrap();
        assert_eq!(put(&filling), []);

        // A visible frame the extension could not read, from the login's website, is asked for
        // when no readable frame takes the password; nothing is filled meanwhile.
        let closed = |page: &str, shown| ClosedFrame {
            page: page.to_owned(),
            shown,
        };
        let newsletter = vec![PageField {
            field: 1,
            kind: "email".into(),
            autocomplete: "email".into(),
            shown: true,
            editable: true,
            ..PageField::default()
        }];
        for top in [vec![], newsletter] {
            let filling = core
                .browser_fill(
                    EXAMPLE,
                    PAGE,
                    &[frame(0, PAGE, top)],
                    &[
                        closed("https://ads.example.net/frame", true),
                        closed("https://login.example.com:8443/signin?frame=1", true),
                    ],
                    false,
                )
                .await
                .unwrap();
            assert_eq!(put(&filling), []);
            assert_eq!(
                filling.needs_access.as_deref(),
                Some("https://login.example.com:8443")
            );
        }
        // Hidden frames, frames from other websites, and frames once the page can take the
        // password are not asked for.
        for (top, frames) in [
            (vec![], vec![closed("https://login.example.com/", false)]),
            (vec![], vec![closed("https://evil.example/", true)]),
            (vec![], vec![closed("about:blank", true)]),
            (
                login_page(),
                vec![closed("https://login.example.com/", true)],
            ),
        ] {
            let filling = core
                .browser_fill(EXAMPLE, PAGE, &[frame(0, PAGE, top)], &frames, false)
                .await
                .unwrap();
            assert!(filling.needs_access.is_none(), "{frames:?}");
        }

        // A page that hides its password field, as behind a tab for a text-message sign-in, is
        // reported as such when nothing can be filled.
        let mut hidden = login_page();
        hidden[1].shown = false;
        hidden[0].kind = "number".to_owned();
        let filling = core
            .browser_fill(EXAMPLE, PAGE, &[frame(0, PAGE, hidden.clone())], &[], false)
            .await
            .unwrap();
        assert_eq!(put(&filling), []);
        assert!(filling.password_hidden);
        // Only in a frame the login may be filled into.
        let filling = core
            .browser_fill(
                EXAMPLE,
                PAGE,
                &[frame(2, "https://evil.example/", hidden)],
                &[],
                false,
            )
            .await
            .unwrap();
        assert!(!filling.password_hidden);
    }
}
