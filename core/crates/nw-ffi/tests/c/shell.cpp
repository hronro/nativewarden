// Verifies `nativewarden.h` from C++, matching how the Windows app consumes it.
//
// The header wraps declarations in `extern "C"`; without that guard, linking would fail due to
// C++ name mangling.
//
// Usage: shell <data directory> <expected version>

#include <atomic>
#include <cstdio>
#include <string>

#include "nativewarden.h"

namespace {

std::atomic<int> announced{0};

int fail(const char *what) {
  std::fprintf(stderr, "assertion failed: %s\n", what);
  return 1;
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 3) {
    std::fprintf(stderr, "usage: %s <data directory> <expected version>\n", argv[0]);
    return 2;
  }
  if (std::string(nw_version()) != argv[2]) {
    return fail("version matches expected value");
  }

  // Zero-initialize options; with no `dispatch`, `on_change` runs directly on core threads.
  NwAppOptions options{};
  options.data_dir = argv[1];
  options.context = &announced;
  options.on_change = [](void *context) { ++*static_cast<std::atomic<int> *>(context); };

  char *error = nullptr;
  NwApp *app = nw_app_new(&options, &error);
  if (app == nullptr) {
    std::fprintf(stderr, "nw_app_new failed: %s\n", error != nullptr ? error : "?");
    nw_string_free(error);
    return 1;
  }

  // Enums are plain C enums comparable against accessor return values.
  NwSnapshot *snapshot = nw_app_snapshot(app);
  const NwScreen screen = nw_snapshot_screen(snapshot);
  const bool logged_out = screen == NW_SCREEN_LOGGED_OUT;
  const bool empty = nw_snapshot_item_count(snapshot) == 0;
  const NwScope scope = nw_snapshot_scope(snapshot);
  const NwEditing editing = nw_snapshot_editing(snapshot);
  nw_snapshot_free(snapshot);
  // Drafts are opaque pointers; null when the editor is closed.
  NwDraft *draft = nw_app_draft(app);
  const bool no_draft = draft == nullptr && nw_draft_field_count(draft) == 0;
  nw_draft_free(draft);

  // Without a dispatcher, synchronous state changes notify before returning.
  nw_app_set_search(app, "abc");
  snapshot = nw_app_snapshot(app);
  const bool searching = std::string(nw_snapshot_search(snapshot)) == "abc";
  nw_snapshot_free(snapshot);
  nw_app_free(app);

  if (!logged_out) return fail("new app should be logged out");
  if (!empty) return fail("new app should have no items");
  if (scope != NW_SCOPE_ALL) return fail("new app scope should be All");
  if (editing != NW_EDITING_NONE || !no_draft) return fail("new app should not be editing");
  if (!searching) return fail("search query should match value set");
  if (announced.load() < 1) return fail("change callback should have fired");

  std::puts("ok");
  return 0;
}
