// The same header from C++, which is what the Windows shell is written in.
//
// The header wraps its declarations in `extern "C"`. If it did not, this would compile and
// then fail to link, because C++ would look for the functions under mangled names.
//
// Usage: shell <data directory> <expected version>

#include <atomic>
#include <cstdio>
#include <string>

#include "nativewarden.h"

namespace {

std::atomic<int> announced{0};

int fail(const char *what) {
  std::fprintf(stderr, "not true: %s\n", what);
  return 1;
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::fprintf(stderr, "usage: %s <data directory> <expected version>\n", argv[0]);
    return 2;
  }
  if (std::string(nw_version()) != argv[2]) {
    return fail("the version is the expected one");
  }

  // Zeroed, then filled in: with no `dispatch`, changes are announced on the core's threads.
  NwAppOptions options{};
  options.data_dir = argv[1];
  options.context = &announced;
  options.on_change = [](void *context) { ++*static_cast<std::atomic<int> *>(context); };

  char *error = nullptr;
  NwApp *app = nw_app_new(&options, &error);
  if (app == nullptr) {
    std::fprintf(stderr, "the app did not start: %s\n", error != nullptr ? error : "?");
    nw_string_free(error);
    return 1;
  }

  // The enums are plain C enums, usable by name and comparable to what the accessors return.
  NwSnapshot *snapshot = nw_app_snapshot(app);
  const NwScreen screen = nw_snapshot_screen(snapshot);
  const bool logged_out = screen == NW_SCREEN_LOGGED_OUT;
  const bool empty = nw_snapshot_item_count(snapshot) == 0;
  const NwScope scope = nw_snapshot_scope(snapshot);
  const NwEditing editing = nw_snapshot_editing(snapshot);
  nw_snapshot_free(snapshot);
  // A draft is another pointer to something opaque, and there is none while nothing is edited.
  NwDraft *draft = nw_app_draft(app);
  const bool no_draft = draft == nullptr && nw_draft_field_count(draft) == 0;
  nw_draft_free(draft);

  // A command that changes the state says so before it returns when nothing dispatches it.
  nw_app_set_search(app, "abc");
  snapshot = nw_app_snapshot(app);
  const bool searching = std::string(nw_snapshot_search(snapshot)) == "abc";
  nw_snapshot_free(snapshot);
  nw_app_free(app);

  if (!logged_out) return fail("a new app is logged out");
  if (!empty) return fail("a new app lists nothing");
  if (scope != NW_SCOPE_ALL) return fail("a new app shows everything");
  if (editing != NW_EDITING_NONE || !no_draft) return fail("a new app edits nothing");
  if (!searching) return fail("the search text is what was set");
  if (announced.load() < 1) return fail("the change was announced");

  std::puts("ok");
  return 0;
}
