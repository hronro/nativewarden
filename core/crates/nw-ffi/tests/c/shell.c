/*
 * The smallest shell there can be, written in C.
 *
 * It is built against the committed header and the static library, exactly as the real shells
 * are, and then run, by tests/c.rs. It has what every shell has: something for `context` to
 * point to, a queue that stands in for the main loop, and the habit of taking a new snapshot
 * whenever it is told that something changed. It needs no server.
 *
 * Usage: shell <data directory> <expected version>
 */

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef CRITICAL_SECTION Lock;
static void lock_init(Lock *lock) { InitializeCriticalSection(lock); }
static void lock_take(Lock *lock) { EnterCriticalSection(lock); }
static void lock_give(Lock *lock) { LeaveCriticalSection(lock); }
static void pause_for(unsigned milliseconds) { Sleep(milliseconds); }
#else
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <time.h>
typedef pthread_mutex_t Lock;
static void lock_init(Lock *lock) { pthread_mutex_init(lock, NULL); }
static void lock_take(Lock *lock) { pthread_mutex_lock(lock); }
static void lock_give(Lock *lock) { pthread_mutex_unlock(lock); }
static void pause_for(unsigned milliseconds) {
  struct timespec time;
  time.tv_sec = milliseconds / 1000;
  time.tv_nsec = (long)(milliseconds % 1000) * 1000000L;
  nanosleep(&time, NULL);
}
#endif

#include <stdio.h>
#include <string.h>

#include "nativewarden.h"

#define CHECK(condition)                                                              \
  do {                                                                                \
    if (!(condition)) {                                                               \
      fprintf(stderr, "%s:%d: not true: %s\n", __FILE__, __LINE__, #condition);       \
      exit(1);                                                                        \
    }                                                                                 \
  } while (0)

/* ---------------------------------------------------------------------------------------- */
/* The shell's side of the contract                                                         */
/* ---------------------------------------------------------------------------------------- */

#define QUEUE_SIZE 64

typedef struct Call {
  void (*function)(void *);
  void *argument;
} Call;

/* What `context` points to. */
typedef struct Shell {
  Lock lock;
  /* Calls waiting for the main thread, and how many were ever asked for. Behind the lock:
   * the core queues them from threads of its own. */
  Call queue[QUEUE_SIZE];
  size_t queued;
  unsigned dispatched;
  /* How often the shell was told of a change. Only the main thread touches this. */
  unsigned announced;
} Shell;

/* Runs on the main thread, because `dispatch` below sees to that. */
static void on_change(void *context) {
  Shell *shell = context;
  shell->announced += 1;
}

/* "Run this on the main thread, later." */
static void dispatch(void *context, void (*function)(void *), void *argument) {
  Shell *shell = context;
  lock_take(&shell->lock);
  /* A full queue loses nothing: every call says only that something changed, and the ones
   * already waiting say so too. */
  if (shell->queued < QUEUE_SIZE) {
    shell->queue[shell->queued].function = function;
    shell->queue[shell->queued].argument = argument;
    shell->queued += 1;
  }
  shell->dispatched += 1;
  lock_give(&shell->lock);
}

/* One turn of the main loop: runs what is waiting. */
static void turn(Shell *shell) {
  Call calls[QUEUE_SIZE];
  size_t count, index;
  lock_take(&shell->lock);
  count = shell->queued;
  memcpy(calls, shell->queue, count * sizeof(Call));
  shell->queued = 0;
  lock_give(&shell->lock);
  for (index = 0; index < count; index++) {
    calls[index].function(calls[index].argument);
  }
}

static unsigned dispatched(Shell *shell) {
  unsigned count;
  lock_take(&shell->lock);
  count = shell->dispatched;
  lock_give(&shell->lock);
  return count;
}

/* Turns the main loop until a snapshot shows what is wanted, looking again only when told
 * that something changed. Gives up after half a minute. */
static void wait_for(Shell *shell, const NwApp *app, const char *what,
                     bool (*wanted)(const NwSnapshot *)) {
  unsigned seen = shell->announced - 1;
  int turns;
  for (turns = 0; turns < 6000; turns++) {
    turn(shell);
    if (shell->announced != seen) {
      NwSnapshot *snapshot = nw_app_snapshot(app);
      bool there = wanted(snapshot);
      seen = shell->announced;
      nw_snapshot_free(snapshot);
      if (there) {
        return;
      }
    }
    pause_for(5);
  }
  fprintf(stderr, "the state never showed %s\n", what);
  exit(1);
}

/* ---------------------------------------------------------------------------------------- */
/* What it waits for                                                                        */
/* ---------------------------------------------------------------------------------------- */

static bool settled_with(const NwSnapshot *snapshot, NwProblem problem) {
  return nw_snapshot_activity(snapshot) == NW_ACTIVITY_IDLE &&
         nw_snapshot_problem(snapshot) == problem;
}

static bool no_problem(const NwSnapshot *snapshot) {
  return settled_with(snapshot, NW_PROBLEM_NONE);
}

static bool network_problem(const NwSnapshot *snapshot) {
  return settled_with(snapshot, NW_PROBLEM_NETWORK);
}

static bool not_logged_in(const NwSnapshot *snapshot) {
  return settled_with(snapshot, NW_PROBLEM_NOT_LOGGED_IN);
}

static bool invalid_input(const NwSnapshot *snapshot) {
  return settled_with(snapshot, NW_PROBLEM_INVALID_INPUT);
}

static bool searching_for_abc(const NwSnapshot *snapshot) {
  return strcmp(nw_snapshot_search(snapshot), "abc") == 0;
}

/* ---------------------------------------------------------------------------------------- */

int main(int argc, char **argv) {
  static Shell shell;
  NwAppOptions options;
  NwApp *app;
  NwSnapshot *first;
  NwSnapshot *snapshot;
  char *error = NULL;
  uint64_t revision, items_revision, detail_revision;
  uint32_t seconds_left = 0;
  unsigned calls;

  if (argc != 3) {
    fprintf(stderr, "usage: %s <data directory> <expected version>\n", argv[0]);
    return 2;
  }
  lock_init(&shell.lock);

  CHECK(strcmp(nw_version(), argv[2]) == 0);
  CHECK(strlen(nw_default_server()) > 0);
  CHECK(!nw_server_is_unencrypted(nw_default_server()));
  CHECK(nw_server_is_unencrypted("http://vault.example.com"));
  CHECK(!nw_server_is_unencrypted(NULL));

  memset(&options, 0, sizeof options);
  options.data_dir = argv[1];
  options.on_change = on_change;
  options.dispatch = dispatch;
  options.context = &shell;
  app = nw_app_new(&options, &error);
  if (app == NULL) {
    fprintf(stderr, "the app did not start: %s\n", error != NULL ? error : "no reason given");
    nw_string_free(error);
    return 1;
  }
  CHECK(error == NULL);

  /* A new app: nobody is logged in, and every accessor has an answer. */
  first = nw_app_snapshot(app);
  CHECK(first != NULL);
  CHECK(nw_snapshot_screen(first) == NW_SCREEN_LOGGED_OUT);
  CHECK(nw_snapshot_activity(first) == NW_ACTIVITY_IDLE);
  CHECK(nw_snapshot_problem(first) == NW_PROBLEM_NONE);
  CHECK(nw_snapshot_problem_message(first) == NULL);
  CHECK(nw_snapshot_challenge(first) == NW_CHALLENGE_NONE);
  CHECK(nw_snapshot_two_factor_count(first) == 0);
  CHECK(nw_snapshot_two_factor_provider(first, 0) == NW_TWO_FACTOR_PROVIDER_OTHER);
  CHECK(nw_snapshot_email(first) == NULL);
  CHECK(nw_snapshot_server(first) == NULL);
  CHECK(nw_snapshot_last_sync(first) == -1);
  CHECK(strcmp(nw_snapshot_search(first), "") == 0);
  CHECK(nw_snapshot_item_count(first) == 0);
  CHECK(nw_snapshot_item_id(first, 0) == NULL);
  CHECK(nw_snapshot_item_name(first, 0) == NULL);
  CHECK(nw_snapshot_item_subtitle(first, 0) == NULL);
  CHECK(nw_snapshot_item_kind(first, 0) == NW_ITEM_KIND_OTHER);
  CHECK(!nw_snapshot_item_favorite(first, 0));
  CHECK(!nw_snapshot_has_detail(first));
  CHECK(nw_snapshot_detail_id(first) == NULL);
  CHECK(nw_snapshot_detail_name(first) == NULL);
  CHECK(nw_snapshot_detail_kind(first) == NW_ITEM_KIND_OTHER);
  CHECK(!nw_snapshot_detail_favorite(first));
  CHECK(nw_snapshot_detail_folder(first) == NULL);
  CHECK(nw_snapshot_detail_organization(first) == NULL);
  CHECK(nw_snapshot_detail_field_count(first) == 0);
  CHECK(nw_snapshot_detail_field_role(first, 0) == NW_FIELD_ROLE_CUSTOM);
  CHECK(nw_snapshot_detail_field_label(first, 0) == NULL);
  CHECK(nw_snapshot_detail_field_value(first, 0) == NULL);
  CHECK(!nw_snapshot_detail_field_concealed(first, 0));
  CHECK(!nw_snapshot_detail_trashed(first));
  /* Nothing to change, and no editor. */
  CHECK(nw_snapshot_scope(first) == NW_SCOPE_ALL);
  CHECK(!nw_snapshot_can_change(first));
  CHECK(nw_snapshot_editing(first) == NW_EDITING_NONE);
  CHECK(nw_snapshot_draft_revision(first) == 0);
  CHECK(!nw_snapshot_draft_changed(first));
  CHECK(!nw_snapshot_draft_can_save(first));
  CHECK(nw_app_draft(app) == NULL);
  CHECK(nw_app_clear_clipboard_seconds(app) == 90);
  revision = nw_snapshot_revision(first);
  items_revision = nw_snapshot_items_revision(first);
  detail_revision = nw_snapshot_detail_revision(first);

  /* A command returns at once. What comes of it is announced, through the queue, and the
   * shell looks again. Nothing listens on that port. */
  nw_app_login(app, "http://127.0.0.1:9", "nobody@example.com", "x", false);
  wait_for(&shell, app, "that the server cannot be reached", network_problem);
  CHECK(shell.announced > 0);
  CHECK(dispatched(&shell) > 0);
  snapshot = nw_app_snapshot(app);
  CHECK(nw_snapshot_revision(snapshot) > revision);
  CHECK(nw_snapshot_screen(snapshot) == NW_SCREEN_LOGGED_OUT);
  CHECK(nw_snapshot_problem_message(snapshot) != NULL);
  CHECK(strlen(nw_snapshot_problem_message(snapshot)) > 0);
  /* The list and the detail have their own revisions, which only ever go up. */
  CHECK(nw_snapshot_items_revision(snapshot) >= items_revision);
  CHECK(nw_snapshot_detail_revision(snapshot) >= detail_revision);
  nw_snapshot_free(snapshot);
  /* The snapshot taken before is a picture, and has not moved. */
  CHECK(nw_snapshot_revision(first) == revision);
  CHECK(nw_snapshot_problem(first) == NW_PROBLEM_NONE);

  /* The other commands, with nothing here for them to act on: each says what is wrong. */
  nw_app_cancel_login(app);
  wait_for(&shell, app, "the problem gone", no_problem);
  nw_app_unlock(app, "x");
  wait_for(&shell, app, "that nobody is logged in, after unlocking", not_logged_in);
  nw_app_lock(app);
  wait_for(&shell, app, "the problem gone, after locking", no_problem);
  nw_app_sync(app);
  wait_for(&shell, app, "that nobody is logged in, after syncing", not_logged_in);
  nw_app_answer_two_factor(app, NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR, "000000");
  wait_for(&shell, app, "that no login is waiting for a code", invalid_input);
  nw_app_cancel_login(app);
  wait_for(&shell, app, "the problem gone again", no_problem);
  nw_app_answer_device_verification(app, "000000");
  wait_for(&shell, app, "that no login is waiting for a device code", invalid_input);
  nw_app_cancel_login(app);
  wait_for(&shell, app, "the problem gone a third time", no_problem);
  nw_app_request_email_code(app);
  wait_for(&shell, app, "that no login is waiting for an email", invalid_input);

  /* Nor is there anything to change, or to open an editor on. */
  nw_app_new_item(app, NW_ITEM_KIND_LOGIN);
  wait_for(&shell, app, "that nobody is logged in, to make a login", not_logged_in);
  nw_app_save(app);
  wait_for(&shell, app, "that nothing is being edited", invalid_input);
  nw_app_edit_selected(app);
  wait_for(&shell, app, "that nobody is logged in, to edit an item", not_logged_in);
  nw_app_trash_selected(app);
  wait_for(&shell, app, "that nothing is selected", invalid_input);
  nw_app_restore_selected(app);
  nw_app_delete_selected(app);
  nw_app_set_favorite(app, true);
  /* What would go into an editor goes nowhere when none is open. */
  nw_app_draft_set_name(app, "x");
  nw_app_draft_set_value(app, 0, "x");
  nw_app_draft_set_label(app, 0, "x");
  nw_app_draft_set_concealed(app, 0, true);
  nw_app_draft_add_field(app, NW_FIELD_ROLE_URI);
  nw_app_draft_remove_field(app, 0);
  nw_app_draft_set_folder(app, NULL);
  nw_app_draft_set_favorite(app, false);
  nw_app_draft_generate_password(app);
  CHECK(nw_app_draft(app) == NULL);
  nw_app_set_scope(app, NW_SCOPE_TRASH);
  nw_app_cancel_edit(app);
  wait_for(&shell, app, "the problem gone a fourth time", no_problem);

  nw_app_set_search(app, "abc");
  wait_for(&shell, app, "the search text", searching_for_abc);
  nw_app_select(app, "no-such-item");
  nw_app_select(app, NULL);
  CHECK(nw_app_reveal(app, "no-such-item", 0) == NULL);
  CHECK(nw_app_totp(app, "no-such-item", &seconds_left, NULL) == NULL);
  nw_app_logout(app);

  /* Null for an app, a snapshot or a string is answered, not punished. */
  nw_app_login(NULL, NULL, NULL, NULL, false);
  nw_app_login(app, NULL, NULL, NULL, false);
  CHECK(nw_app_snapshot(NULL) == NULL);
  CHECK(nw_snapshot_screen(NULL) == NW_SCREEN_LOGGED_OUT);
  CHECK(nw_snapshot_search(NULL) == NULL);
  CHECK(nw_app_reveal(NULL, NULL, 0) == NULL);
  CHECK(nw_app_totp(app, NULL, NULL, NULL) == NULL);
  nw_app_save(NULL);
  nw_app_set_scope(NULL, NW_SCOPE_ALL);
  nw_app_draft_set_value(NULL, 0, NULL);
  CHECK(nw_app_draft(NULL) == NULL);
  CHECK(nw_draft_name(NULL) == NULL);
  CHECK(nw_draft_folder(NULL) == NULL);
  CHECK(nw_draft_kind(NULL) == NW_ITEM_KIND_OTHER);
  CHECK(nw_draft_field_count(NULL) == 0);
  CHECK(nw_draft_field_role(NULL, 0) == NW_FIELD_ROLE_CUSTOM);
  CHECK(nw_draft_field_value(NULL, 0) == NULL);
  CHECK(nw_draft_folder_count(NULL) == 0);
  CHECK(!nw_draft_can_add(NULL, NW_FIELD_ROLE_CUSTOM));
  CHECK(!nw_draft_field_can_remove(NULL, 0));
  CHECK(nw_snapshot_scope(NULL) == NW_SCOPE_ALL);
  CHECK(nw_snapshot_editing(NULL) == NW_EDITING_NONE);
  nw_draft_free(NULL);
  nw_snapshot_free(NULL);
  nw_string_free(NULL);
  nw_app_free(NULL);

  /* The app is freed with a login under way. Once that returns the core calls nothing more;
   * what is still in the queue is the shell's own to drop, and a snapshot taken earlier can
   * still be read. */
  nw_app_login(app, "http://127.0.0.1:9", "nobody@example.com", "x", false);
  nw_app_free(app);
  calls = dispatched(&shell);
  pause_for(200);
  CHECK(dispatched(&shell) == calls);
  CHECK(nw_snapshot_screen(first) == NW_SCREEN_LOGGED_OUT);
  nw_snapshot_free(first);

  puts("ok");
  return 0;
}
