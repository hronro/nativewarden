//! The questions the core asks: to confirm what cannot be undone, for the master password of
//! an item that asks for it again, to allow the use of an SSH key, and to read a notice.
//!
//! Each of them is in the view until it is answered, and the core does nothing before that.
//! This shows the dialog for whatever the view asks, takes it away when the view stops asking,
//! and passes on the answer.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use gtk::glib;
use nw_core::{Confirmation, DeviceAnswer, Notice, PasswordAsk, SshQuestion, View};
use zeroize::Zeroizing;

use crate::{shell::Shell, ui::weakly, words};

/// A dialog that is open for something the view asks, with the flag that tells its closing by
/// the app, because the view no longer asks, from its closing by the person.
struct Open<Asked> {
    asked: Asked,
    dialog: adw::Dialog,
    /// Set before the app closes the dialog itself, so that this is not taken for an answer.
    withdrawn: Rc<Cell<bool>>,
}

impl<Asked> Open<Asked> {
    /// Closes the dialog without it counting as an answer.
    fn withdraw(self) {
        self.withdrawn.set(true);
        crate::ui::close_for_good(&self.dialog);
    }
}

/// The dialogs for what the view asks.
pub struct Asks {
    shell: Rc<Shell>,
    /// The window the dialogs belong to.
    window: glib::WeakRef<gtk::Window>,
    confirm: RefCell<Option<Open<Confirmation>>>,
    /// The master password prompt that is open, by the item it is for and whether it says
    /// that the last password was wrong.
    password: RefCell<Option<Open<(String, bool)>>>,
    /// The SSH request being asked about, by its ID.
    ssh: RefCell<Option<Open<u64>>>,
    notice: RefCell<Option<Open<Notice>>>,
    /// Whether the core was already told, for its present asking, that there is no device
    /// to unlock with.
    said_no_device: Cell<bool>,
    /// The SSH request the core was told the same about.
    no_device_for: Cell<Option<u64>>,
}

impl Asks {
    /// Sets up the dialogs for `window`, none of them open.
    pub fn new(shell: &Rc<Shell>, window: &impl IsA<gtk::Window>) -> Rc<Self> {
        Rc::new(Self {
            shell: shell.clone(),
            window: window.upcast_ref::<gtk::Window>().downgrade(),
            confirm: RefCell::default(),
            password: RefCell::default(),
            ssh: RefCell::default(),
            notice: RefCell::default(),
            said_no_device: Cell::new(false),
            no_device_for: Cell::new(None),
        })
    }

    /// Opens, updates, and closes the dialogs for what the view asks now.
    pub fn render(self: &Rc<Self>, view: &View) {
        self.show_confirmation(view.confirm.as_ref());
        self.show_password_ask(view.password_ask.as_ref());
        self.show_ssh_question(view);
        self.show_notice(view.notice);
        // This app has no fingerprint or other device unlock yet. Saying so lets the core go
        // on to what it does without one. It is said once each time the core asks: the answer
        // is itself a change to the view, and must not be given again for the same asking.
        if !view.asks_device {
            self.said_no_device.set(false);
        } else if !self.said_no_device.replace(true) {
            self.shell
                .app()
                .device_answered(None, DeviceAnswer::Unavailable);
        }
    }

    fn present(&self, dialog: &impl IsA<adw::Dialog>) {
        dialog.present(self.window.upgrade().as_ref());
    }

    fn show_confirmation(self: &Rc<Self>, asked: Option<&Confirmation>) {
        if self.confirm.borrow().as_ref().map(|open| &open.asked) == asked {
            return;
        }
        if let Some(open) = self.confirm.take() {
            open.withdraw();
        }
        let Some(asked) = asked else {
            return;
        };
        let question = words::question(asked);
        let dialog = adw::AlertDialog::new(Some(&question.heading), Some(question.body));
        dialog.add_responses(&[("cancel", question.cancel), ("confirm", question.confirm)]);
        dialog.set_response_appearance("confirm", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.set_widget_name("ask.confirm");
        let withdrawn = Rc::new(Cell::new(false));
        dialog.connect_response(None, {
            let withdrawn = withdrawn.clone();
            weakly!(self => move |me, _, response| {
                if !withdrawn.get() {
                    me.confirm.take();
                    me.shell.app().answer_confirm(response == "confirm");
                }
            })
        });
        self.present(&dialog);
        self.confirm.replace(Some(Open {
            asked: asked.clone(),
            dialog: dialog.upcast(),
            withdrawn,
        }));
    }

    /// Asks for the master password of an item that asks for it again.
    ///
    /// The prompt closes when it is answered, and the core checks the password. If it was
    /// wrong, the core asks again and says so, and the prompt opens again saying the same.
    fn show_password_ask(self: &Rc<Self>, asked: Option<&PasswordAsk>) {
        // While a password is being checked there is nothing to ask.
        let asked = asked
            .filter(|asked| !asked.checking)
            .map(|asked| (asked.item_name.clone(), asked.wrong));
        if self.password.borrow().as_ref().map(|open| &open.asked) == asked.as_ref() {
            return;
        }
        if let Some(open) = self.password.take() {
            open.withdraw();
        }
        let Some((item, wrong)) = asked else {
            return;
        };
        let heading = format!("Enter your master password for “{item}”");
        let body = if wrong {
            "Incorrect master password. Please try again."
        } else {
            "This item requires your master password before you can view or change it."
        };
        let dialog = adw::AlertDialog::new(Some(&heading), Some(body));
        let entry = gtk::PasswordEntry::builder()
            .show_peek_icon(true)
            .placeholder_text("Master Password")
            .activates_default(true)
            .build();
        entry.set_widget_name("ask.password.entry");
        dialog.set_extra_child(Some(&entry));
        dialog.add_responses(&[("cancel", "Cancel"), ("continue", "Continue")]);
        dialog.set_response_appearance("continue", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("continue"));
        dialog.set_close_response("cancel");
        // There is nothing to check until something is typed.
        dialog.set_response_enabled("continue", false);
        dialog.set_widget_name("ask.password");
        entry.connect_changed({
            let dialog = dialog.downgrade();
            move |entry| {
                if let Some(dialog) = dialog.upgrade() {
                    dialog.set_response_enabled("continue", !entry.text().is_empty());
                }
            }
        });
        let withdrawn = Rc::new(Cell::new(false));
        dialog.connect_response(None, {
            let withdrawn = withdrawn.clone();
            let entry = entry.clone();
            weakly!(self => move |me, _, response| {
                if withdrawn.get() {
                    return;
                }
                me.password.take();
                let password = Zeroizing::new(entry.text().to_string());
                // The field keeps nothing once it has been read.
                entry.set_text("");
                if response == "continue" && !password.is_empty() {
                    me.shell.app().confirm_password(&password);
                } else {
                    me.shell.app().decline_password();
                }
            })
        });
        dialog.set_focus(Some(&entry));
        self.present(&dialog);
        self.password.replace(Some(Open {
            asked: (item, wrong),
            dialog: dialog.upcast(),
            withdrawn,
        }));
    }

    fn show_ssh_question(self: &Rc<Self>, view: &View) {
        let request = view.ssh_request.as_deref();
        if let (SshQuestion::Device, Some(request)) = (view.ssh_question, request) {
            // Without device verification the core asks in words instead. Each request is
            // told so once, for the same reason as above.
            if self.no_device_for.replace(Some(request.id)) != Some(request.id) {
                self.shell
                    .app()
                    .device_answered(Some(request.id), DeviceAnswer::Unavailable);
            }
            return;
        }
        let asked = request.filter(|_| view.ssh_question == SshQuestion::Words);
        if self.ssh.borrow().as_ref().map(|open| open.asked) == asked.map(|request| request.id) {
            return;
        }
        if let Some(open) = self.ssh.take() {
            open.withdraw();
        }
        let Some(request) = asked else {
            return;
        };
        let body = [
            Some(words::ssh_purpose(request)),
            words::ssh_forwarded_warning(request).map(str::to_owned),
            Some(request.fingerprint.clone()),
        ]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
        let heading = format!("Allow use of SSH key “{}”?", request.key_name);
        let dialog = adw::AlertDialog::new(Some(&heading), Some(&body));
        dialog.add_responses(&[("deny", "Deny"), ("allow", "Allow")]);
        // This can appear while the person is typing somewhere else, so neither Return nor
        // Escape allows anything.
        dialog.set_default_response(Some("deny"));
        dialog.set_close_response("deny");
        if request.peer.forwarded {
            dialog.set_response_appearance("allow", adw::ResponseAppearance::Destructive);
        }
        dialog.set_widget_name("ask.ssh");
        let id = request.id;
        let withdrawn = Rc::new(Cell::new(false));
        dialog.connect_response(None, {
            let withdrawn = withdrawn.clone();
            weakly!(self => move |me, _, response| {
                if !withdrawn.get() {
                    me.ssh.take();
                    me.shell.app().answer_ssh_request(id, response == "allow");
                }
            })
        });
        if let Some(window) = self.window.upgrade() {
            // Whoever is waiting at a terminal needs to see the question.
            window.present();
        }
        self.present(&dialog);
        self.ssh.replace(Some(Open {
            asked: id,
            dialog: dialog.upcast(),
            withdrawn,
        }));
    }

    fn show_notice(self: &Rc<Self>, notice: Option<Notice>) {
        if self.notice.borrow().as_ref().map(|open| open.asked) == notice {
            return;
        }
        if let Some(open) = self.notice.take() {
            open.withdraw();
        }
        let Some(notice) = notice else {
            return;
        };
        let (heading, body) = match notice {
            Notice::SettingsReset => (
                "Your settings were reset",
                "The settings file was modified outside of NativeWarden. For security, NativeWarden ignored the modified file and restored all settings to their defaults. You can set them again in Preferences.",
            ),
        };
        let dialog = adw::AlertDialog::new(Some(heading), Some(body));
        dialog.add_responses(&[("ok", "OK")]);
        dialog.set_default_response(Some("ok"));
        dialog.set_close_response("ok");
        dialog.set_widget_name("ask.notice");
        let withdrawn = Rc::new(Cell::new(false));
        dialog.connect_response(None, {
            let withdrawn = withdrawn.clone();
            weakly!(self => move |me, _, _| {
                if !withdrawn.get() {
                    me.notice.take();
                    me.shell.app().dismiss_notice();
                }
            })
        });
        self.present(&dialog);
        self.notice.replace(Some(Open {
            asked: notice,
            dialog: dialog.upcast(),
            withdrawn,
        }));
    }
}

/// Asks for the name of a folder: a new one, or another name for `current`. `named` is called
/// with the name once the person gives one.
pub fn ask_folder_name(
    parent: &impl IsA<gtk::Widget>,
    current: Option<&str>,
    named: impl Fn(&str) + 'static,
) {
    let heading = match current {
        Some(current) => format!("Rename “{current}”"),
        None => "New Folder".to_owned(),
    };
    let dialog = adw::AlertDialog::new(
        Some(&heading),
        Some("Folders are private to your account and help organize your items."),
    );
    let entry = gtk::Entry::builder()
        .placeholder_text("Folder Name")
        .text(current.unwrap_or_default())
        .activates_default(true)
        .build();
    entry.set_widget_name("ask.folder.name");
    dialog.set_extra_child(Some(&entry));
    dialog.add_responses(&[
        ("cancel", "Cancel"),
        (
            "name",
            if current.is_some() {
                "Rename"
            } else {
                "Create"
            },
        ),
    ]);
    dialog.set_response_appearance("name", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("name"));
    dialog.set_close_response("cancel");
    dialog.set_response_enabled("name", !entry.text().trim().is_empty());
    dialog.set_widget_name("ask.folder");
    entry.connect_changed({
        let dialog = dialog.downgrade();
        move |entry| {
            if let Some(dialog) = dialog.upgrade() {
                dialog.set_response_enabled("name", !entry.text().trim().is_empty());
            }
        }
    });
    dialog.connect_response(None, move |_, response| {
        let name = entry.text();
        if response == "name" && !name.trim().is_empty() {
            named(name.trim());
        }
    });
    dialog.set_focus(Some(
        &dialog
            .extra_child()
            .unwrap_or_else(|| dialog.clone().upcast()),
    ));
    dialog.present(Some(parent));
}

/// Shows how to have `ssh` use one key of the vault for a host: the line for `~/.ssh/config`,
/// and the key's public half, which `ssh` reads from a file to know which key to ask for.
pub fn show_ssh_host_setup(
    parent: &impl IsA<gtk::Widget>,
    shell: &Rc<Shell>,
    setup: nw_core::SshHostSetup,
) {
    let config = gtk::Label::builder()
        .label(&setup.config)
        .selectable(true)
        .xalign(0.0)
        .wrap(true)
        .build();
    config.add_css_class("exact");
    config.set_widget_name("ask.sshSetup.config");
    let dialog = adw::AlertDialog::new(
        Some("Use This Key for a Host"),
        Some(&format!(
            "Save the public key as “{}” in your .ssh folder, then add these lines to ~/.ssh/config with the host’s own address. The private key stays in your vault.",
            setup.file_name
        )),
    );
    dialog.set_extra_child(Some(&config));
    dialog.add_responses(&[
        ("close", "Close"),
        ("copy", "Copy Lines"),
        ("save", "Save Public Key…"),
    ]);
    dialog.set_default_response(Some("save"));
    dialog.set_close_response("close");
    dialog.set_widget_name("ask.sshSetup");
    let shell = shell.clone();
    let window = parent.root().and_downcast::<gtk::Window>();
    dialog.connect_response(None, move |_, response| match response {
        "copy" => shell.clipboard.copy(&setup.config, false, 0),
        "save" => {
            let chooser = gtk::FileDialog::builder()
                .title("Save Public Key")
                .initial_name(&setup.file_name)
                .build();
            if let Some(folder) = &setup.folder {
                chooser.set_initial_folder(Some(&gtk::gio::File::for_path(folder)));
            }
            let key = setup.public_key.clone();
            chooser.save(
                window.as_ref(),
                gtk::gio::Cancellable::NONE,
                move |chosen| {
                    let Some(path) = chosen.ok().and_then(|file| file.path()) else {
                        return;
                    };
                    // A public key is no secret; it is written the way any file is saved.
                    if let Err(error) = std::fs::write(&path, key.as_bytes()) {
                        eprintln!("failed to save the public key: {error}");
                    }
                },
            );
        }
        _ => {}
    });
    dialog.present(Some(parent));
}
