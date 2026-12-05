#pragma once

#include "nativewarden.h"

// The Rust core, as the rest of the app holds it.
//
// The core owns the logic, the state an app shows included. What is here only reaches it:
// it opens the core, has changes announced on the thread of the user interface, hands out
// pictures of the state to draw, and passes on what the user does. No rule lives on this
// side.
namespace nw
{
    struct TypedText;

    // Text from the core, which is UTF-8, as Windows has it. Nothing for a null.
    std::wstring Wide(char const* text);

    // An item as it is being edited, copied out of the core. It holds the item's secrets,
    // which are written over when it is let go of.
    class Draft
    {
    public:
        explicit Draft(NwDraft* draft) noexcept : m_draft(draft) {}
        Draft(Draft&& other) noexcept : m_draft(std::exchange(other.m_draft, nullptr)) {}
        Draft(Draft const&) = delete;
        Draft& operator=(Draft const&) = delete;
        Draft& operator=(Draft&&) = delete;
        ~Draft() { nw_draft_free(m_draft); }

        // For the accessors of the core's header, each of which takes a draft.
        NwDraft const* get() const noexcept { return m_draft; }

    private:
        NwDraft* m_draft;
    };

    // A picture of everything there is to draw, which does not change once it is taken. It
    // is given back to the core when it is let go of.
    class Snapshot
    {
    public:
        explicit Snapshot(NwSnapshot* snapshot) noexcept : m_snapshot(snapshot) {}
        Snapshot(Snapshot&& other) noexcept : m_snapshot(std::exchange(other.m_snapshot, nullptr)) {}
        Snapshot(Snapshot const&) = delete;
        Snapshot& operator=(Snapshot const&) = delete;
        Snapshot& operator=(Snapshot&&) = delete;
        ~Snapshot() { nw_snapshot_free(m_snapshot); }

        // For the accessors of the core's header, each of which takes a snapshot.
        NwSnapshot const* get() const noexcept { return m_snapshot; }

        NwScreen Screen() const noexcept { return nw_snapshot_screen(m_snapshot); }
        NwActivity Activity() const noexcept { return nw_snapshot_activity(m_snapshot); }
        // Why the last command failed, and what the core has to add to the kind of problem.
        NwProblem Problem() const noexcept { return nw_snapshot_problem(m_snapshot); }
        std::wstring ProblemDetail() const { return Wide(nw_snapshot_problem_detail(m_snapshot)); }
        // What a login is waiting for, and the two-step methods to offer for it.
        NwChallenge Challenge() const noexcept { return nw_snapshot_challenge(m_snapshot); }
        std::vector<NwTwoFactorProvider> TwoFactorProviders() const;
        // The form a login is entered in, as the core holds it. Where the login goes;
        // whether to warn that it would go there unencrypted, and whether that was said to
        // be meant; which method the code is to come from, whether there are methods to
        // choose between, whether a code can be had by email, and whether one can be
        // entered at all. The form draws these and has no rule of its own about them.
        std::wstring LoginServer() const { return Wide(nw_snapshot_login_server(m_snapshot)); }
        bool LoginWarnsUnencrypted() const noexcept { return nw_snapshot_login_warns_unencrypted(m_snapshot); }
        bool LoginAllowsUnencrypted() const noexcept { return nw_snapshot_login_allows_unencrypted(m_snapshot); }
        size_t TwoFactorChosen() const noexcept { return nw_snapshot_two_factor_chosen(m_snapshot); }
        bool LoginOffersMethods() const noexcept { return nw_snapshot_login_offers_methods(m_snapshot); }
        bool LoginOffersEmailCode() const noexcept { return nw_snapshot_login_offers_email_code(m_snapshot); }
        bool LoginTakesCode() const noexcept { return nw_snapshot_login_takes_code(m_snapshot); }
        // Whose vault it is, and where it is kept.
        std::wstring Email() const { return Wide(nw_snapshot_email(m_snapshot)); }
        std::wstring Server() const { return Wide(nw_snapshot_server(m_snapshot)); }
        // Whether a command can be done just now, which is the core's to say.
        bool Can(NwCommand command) const noexcept { return nw_snapshot_can(m_snapshot, command); }
        // The text the list is filtered by.
        std::wstring Search() const { return Wide(nw_snapshot_search(m_snapshot)); }
        // Whether what is selected has a command at all, done just now or not: a shell
        // makes the buttons beside an item from this.
        bool Offers(NwCommand command) const noexcept { return nw_snapshot_offers(m_snapshot, command); }
        // Which of the things there are to say about the vault goes in the one line for it.
        NwStatusLine Status() const noexcept { return nw_snapshot_status(m_snapshot); }
        // Whether the vault can be unlocked with the device, which here is Windows Hello,
        // and whether the device is to be asked for that now without the user having
        // said so. Both are the core's to say.
        bool DeviceUnlock() const noexcept { return nw_snapshot_device_unlock(m_snapshot); }
        bool AsksDevice() const noexcept { return nw_snapshot_asks_device(m_snapshot); }
        // Something the core has for the user to be told, if there is anything.
        NwNotice Notice() const noexcept { return nw_snapshot_notice(m_snapshot); }
        // A request to type a login into another program's window: where it has got to,
        // which request it is, and the title of the window it is for.
        NwTypingStage TypingStage() const noexcept { return nw_snapshot_typing_stage(m_snapshot); }
        uint64_t TypingRequest() const noexcept { return nw_snapshot_typing_request(m_snapshot); }
        std::wstring TypingWindow() const { return Wide(nw_snapshot_typing_window(m_snapshot)); }
        // A login's code that is offered, once the login was filled in somewhere that had
        // no place for it: the number of the offer, or zero for none, whose code it is,
        // and whether it can be typed.
        uint64_t CodeOffer() const noexcept { return nw_snapshot_code_offer(m_snapshot); }
        std::wstring CodeLogin() const { return Wide(nw_snapshot_code_login(m_snapshot)); }
        bool CodeTypes() const noexcept { return nw_snapshot_code_types(m_snapshot); }
        // Where on the screen the login was filled in, as the browser that filled it in
        // measures: the fields it went into. Nothing where that is not known.
        std::optional<RECT> CodeNear() const noexcept
        {
            int32_t x = 0;
            int32_t y = 0;
            uint32_t width = 0;
            uint32_t height = 0;
            if (!nw_snapshot_code_near(m_snapshot, &x, &y, &width, &height) || width == 0 || height == 0)
            {
                return std::nullopt;
            }
            return RECT{ x, y, x + static_cast<LONG>(width), y + static_cast<LONG>(height) };
        }
        // The item that is selected, if one is: what the detail shows.
        bool HasDetail() const noexcept { return nw_snapshot_has_detail(m_snapshot); }
        std::wstring DetailId() const { return Wide(nw_snapshot_detail_id(m_snapshot)); }

    private:
        NwSnapshot* m_snapshot;
    };

    class Core
    {
    public:
        // Opens the core, on the thread of the user interface: changes are announced there.
        // Where it cannot be opened nothing is returned, and `problem` says why.
        static std::shared_ptr<Core> Open(std::wstring& problem);

        Core(Core const&) = delete;
        Core& operator=(Core const&) = delete;
        ~Core();

        // The version of the core this was built with.
        static std::wstring Version();

        // The state as it is now.
        Snapshot Take() const;

        // Has `changed` called, on the thread of the user interface, after every change to
        // the state, until what is returned is handed to `Unfollow`. What is called takes a
        // new snapshot and draws it: that is the one way anything here follows the core.
        uint32_t Follow(std::function<void()> changed);
        void Unfollow(uint32_t following);

        // What the user does. Each returns at once; what comes of it arrives as a change.
        //
        // Logging in: where to, as far as it has been typed; that going there unencrypted
        // is meant; and then who. The second step: which method, a code by email, and the
        // code, for whatever the login is waiting for.
        void SetLoginServer(std::wstring_view server);
        void SetLoginAllowsUnencrypted(bool allows);
        void Login(std::wstring_view email, std::wstring_view password);
        void ChooseTwoFactor(size_t method);
        void RequestEmailCode();
        void AnswerCode(std::wstring_view code);
        void CancelLogin();
        void Unlock(std::wstring_view password);
        void Lock();
        // Asks whether to log out: the snapshot then says the core is asking, and a yes
        // to that is what logs out.
        void Logout();
        // Answers what the snapshot says the core is asking about before it does it. Yes
        // does it; no leaves everything as it is.
        void AnswerConfirm(bool yes);
        // Says that the user has been told what the snapshot had for them to be told.
        void DismissNotice();
        // Whether the app keeps its window to itself as it starts, to be found by its
        // icon: the core's to say, of an app that something other than its user started.
        bool StartsQuietly(bool byTheUser) const;

        // Typing a login into another program's window. That the shortcut was pressed
        // with this window in front, which gives the number of the request it makes, or
        // zero for none; what is looked for among the logins; which login is meant; the
        // master password for a login that asks for it; and that the request is over.
        // What comes of each is in the snapshot.
        uint64_t TypeInto(std::wstring_view title, std::wstring_view program, bool reachable);
        void TypingSearch(std::wstring_view text);
        // `remember` is what the window is to be remembered by, for the login to be the
        // one for it from now on, or nothing where it is not to be.
        void TypingChoose(std::wstring_view item, std::optional<std::wstring> const& remember = std::nullopt);
        // The shortcut that types what is at a place of the list, as a number, or zero.
        uint32_t TypingFieldShortcut(size_t field) const;
        void TypingPassword(std::wstring_view password);
        void TypingCancel();
        // What is typed for one of the things the login of a request has, by its place
        // in the snapshot's list: nothing where there is nothing to take. It is a
        // secret, which is written over when it is let go of.
        std::optional<TypedText> TakeTyping(uint64_t request, size_t field);
        // The shortcut that asks for a login to be typed, as a number the core makes,
        // and choosing another.
        uint32_t TypingShortcut() const;
        void SetTypingShortcut(uint32_t shortcut);

        // Looking at the vault: fetch it again; look in one of the places the snapshot
        // lists, by its position; filter the list; select an item, or none with nothing.
        void Sync();
        void ChoosePlace(size_t place);
        void SetSearch(std::wstring_view text);
        void Select(std::wstring_view itemId);

        // The value of one of an item's fields, concealed or not. Nothing where the core
        // does not give it: an item that asks for the master password first, for one.
        std::optional<std::wstring> Reveal(std::wstring_view itemId, size_t field);
        // The verification code of an item as it is now, how many seconds it is good for,
        // and how many a code lasts.
        struct Code
        {
            std::wstring text;
            uint32_t secondsLeft{ 0 };
            uint32_t period{ 30 };
        };
        std::optional<Code> CodeOf(std::wstring_view itemId);
        // The code that is offered, for an offer by its number, as it is now: nothing for
        // an offer that is over. The shortcut for what is done with it, as a number, or
        // zero. Taking it, to type it or to copy it, which is the end of the offer:
        // nothing where there is nothing to take. And putting it away.
        std::optional<Code> OfferedCode(uint64_t offer);
        uint32_t CodeShortcut(NwCodeUse use) const;
        std::optional<TypedText> TakeCodeToType(uint64_t offer);
        std::optional<std::wstring> TakeCodeToCopy(uint64_t offer);
        void DismissCode();
        // A code as it is shown: in two halves, where it has them.
        static std::wstring Grouped(std::wstring_view code);

        // Says that something is wanted of the selected item, and returns whether it can
        // be had now. Where it cannot, the core asks for the master password, which the
        // snapshot shows, and remembers what was wanted: `TakeGranted` hands it back, once,
        // when the password has been given. `index` says which field, past password or
        // file, where one of those is wanted.
        bool ReadyFor(NwWanted wanted, size_t index = 0);
        struct Granted
        {
            NwWanted wanted;
            size_t index;
        };
        std::optional<Granted> TakeGranted();
        void ConfirmPassword(std::wstring_view password);
        void DeclinePassword();

        // How long a secret that was copied may stay on the clipboard, or zero for ever.
        uint32_t ClearClipboardSeconds() const;

        // What is done to the selected item. Moving it to the trash and deleting it are
        // said to be wanted first, with `ReadyFor`; deleting, and taking a file off it,
        // the core then asks about, and does on a yes.
        void SetFavorite(bool isFavorite);
        void TrashSelected();
        void RestoreSelected();
        void DeleteSelected();
        // One of the passwords the item had before, by its place among them.
        std::optional<std::wstring> PastPassword(std::wstring_view itemId, size_t index);
        // The item's files, each by its place among them: fetched and written to a path,
        // taken off the item, and a file at a path attached to it.
        void SaveAttachment(size_t index, std::wstring_view path);
        void RemoveAttachment(size_t index);
        void AttachFile(std::wstring_view path);

        // Says that the machine has been left. Whether the vault is then locked is the
        // core's to say.
        void NoteAway();
        // Says that the user has come to the app. Whether the device is then asked to
        // open the vault is the core's to say, and the snapshot says it.
        void NotePresent();

        // Unlocking with the device. Setting it up takes a secret that only the device
        // can make again, what it takes to have it made again, which the core keeps and
        // hands back, and the master password: the core checks it in the background, and
        // the snapshot then says that the vault can be unlocked this way, or what went
        // wrong. The secret is written over here once the core has it.
        void EnableDeviceUnlock(std::vector<uint8_t> const& secret, std::vector<uint8_t> const& handle, std::wstring_view password);
        void DisableDeviceUnlock();
        std::optional<std::vector<uint8_t>> DeviceUnlockHandle() const;

        // The icon of a website, by the host a snapshot named for an item, as the bytes of
        // an image file. Empty if there is none, or none yet: the core finds out in the
        // background, and says with the snapshot's count of icons when to ask again.
        std::vector<uint8_t> Icon(std::wstring_view host);

        // How it went when the device was asked to vouch for the user: with the secret
        // it gave, if it gave one, and the request to use an SSH key that the asking was
        // for, or zero if it was for none. What the answer comes to is the core's to say.
        void DeviceAnswered(uint64_t request, NwDeviceAnswer answer, std::vector<uint8_t> const& secret = {});

        // The SSH agent. A request to use a key that is waiting for the user is answered,
        // by the number the snapshot gives it. What points `ssh` at the agent, and at
        // the key of one item for one server, comes in parts, each to show or to copy.
        void AnswerSshRequest(uint64_t request, bool allows);
        std::wstring SshSetup(NwSshSetup part);
        std::optional<std::wstring> SshHostSetup(std::wstring_view itemId, NwSshHostSetup part);

        // The settings: what one is set to, the values to offer for it in the order to
        // offer them, and a change to one, which the core makes at once and keeps.
        uint64_t Setting(NwSetting setting) const;
        std::vector<uint64_t> SettingChoices(NwSetting setting) const;
        void SetSetting(NwSetting setting, uint64_t value);
        // A password as the settings say one is made, to show and to copy.
        std::optional<std::wstring> GeneratePassword();

        // Folders, each by its name. Deleting one is asked about by the core first; what
        // is in it stays in the vault.
        void CreateFolder(std::wstring_view name);
        void RenameFolder(std::wstring_view name, std::wstring_view newName);
        void DeleteFolder(std::wstring_view name);
        // A Send: the editor opened on one that does not exist yet, of text or of a file,
        // and the password taken off the selected one.
        void NewSend(NwItemKind kind);
        void RemoveSendPassword();

        // The editor. It is opened on an item that does not exist yet, of a kind, or on
        // the selected one; what is in it is saved, or it is closed, which the core asks
        // about first if something would be lost.
        void NewItem(NwItemKind kind);
        void EditSelected();
        void Save();
        void CancelEdit();
        // The item as it is being edited, to draw the editor from. Nothing if no editor is
        // open. It holds the item's secrets: it is let go of as soon as it has been drawn.
        std::optional<Draft> TakeDraft();
        // What is typed and chosen in the editor, each passed on as it happens. A field
        // is told by its place among the draft's fields.
        void SetDraftName(std::wstring_view name);
        void SetDraftValue(size_t field, std::wstring_view value);
        void SetDraftLabel(size_t field, std::wstring_view label);
        void SetDraftConcealed(size_t field, bool isConcealed);
        void SetDraftMatching(size_t field, NwUriMatch matching);
        void AddDraftField(NwFieldRole role);
        void RemoveDraftField(size_t field);
        // Into the folder of this name, or into none.
        void SetDraftFolder(std::optional<std::wstring> const& folder);
        void SetDraftFavorite(bool isFavorite);
        void SetDraftReprompt(bool asksAgain);
        // Has the core make what it says it can make for a field.
        void GenerateDraftPassword();
        void GenerateDraftSshKey();

    private:
        Core() = default;

        static void OnChange(void* context);
        static void Dispatch(void* context, void (*function)(void*), void* argument);

        NwApp* m_app{ nullptr };
        winrt::Microsoft::UI::Dispatching::DispatcherQueue m_queue{ nullptr };
        // Gone once the core is closed: what was queued for it before then is dropped.
        std::shared_ptr<int> m_open{ std::make_shared<int>(0) };
        std::map<uint32_t, std::function<void()>> m_followers;
        uint32_t m_lastFollowing{ 0 };
    };

    // The one core of the app, for whatever draws a part of it. There is none where the
    // core could not be opened, and then nothing that draws it is made.
    std::shared_ptr<Core> const& Shared();
    void Share(std::shared_ptr<Core> core);
}
