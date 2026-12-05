// What the extension and the NativeWarden app say to each other.
//
// The app's side of this is `nw`, the command line, as a browser starts it: see
// cli/src/browser.rs, which this follows. The two have a number for their messages that is
// neither the app's version nor the extension's, since the extension comes from a
// browser's store and the app from elsewhere.

/** The name browsers know the app's command line by. */
export const HOST = "app.nativewarden";

/**
 * The number of the messages this speaks with it. It is 1 until a first version has been
 * brought out, whatever changes in the messages before that.
 */
export const SPOKEN = 1;

/** How things stand with the app, as it says. */
export type State = "not_running" | "incompatible" | "off" | "logged_out" | "locked" | "unlocked";

/** A login the app offers for a page. Nothing in it is secret. */
export interface Login {
  id: string;
  name: string;
  username: string | null;
  /** Whether it asks for the master password again, and so is not given to a browser. */
  reprompt: boolean;
  /**
   * Whether it is for the page that was asked about. One that is not was looked for by
   * name, and is given there only once the person was asked and said so.
   */
  here: boolean;
}

/** A field of a page, as the extension found it: what the page says of it, and no more. */
export interface PageField {
  /** What the field is known by between the extension and the app. */
  field: number;
  kind: string;
  autocomplete: string;
  name: string;
  id: string;
  /** Which of the page's forms it is in, for one that is in a form. */
  form: number | null;
  shown: boolean;
  editable: boolean;
  focused: boolean;
  /**
   * Where it is on the screen, for a field that is shown: from the top left corner of
   * the main screen, in the units the browser's windows are placed in. The app shows
   * what it has to show for a login that was filled in beside the fields it went into,
   * as it does a code that the page had no field for.
   */
  screen: ScreenBox | null;
}

/** A place on the screen. */
export interface ScreenBox {
  x: number;
  y: number;
  width: number;
  height: number;
}

/** What goes into a field: the field, and the text. */
export interface Fill {
  field: number;
  value: string;
}

/** Why the app gave nothing, where the vault is open and it refused. */
export interface Problem {
  code: string;
  message: string;
}

/** What called the extension. */
export type CalledBy = "browser" | "page";

/** What the extension asks. */
export type Asked =
  | {
      ask: "logins";
      page: string;
      search?: string;
      /**
       * What called the extension: the browser's own button for it or the keys for that,
       * or the button the extension can put into a page's fields. The app fills nothing
       * in at once for what was called from inside a page, and takes saying nothing for
       * that.
       */
      called?: CalledBy;
      /** Whether this page was filled in at once before: then the person chooses. */
      filled_before?: boolean;
    }
  | { ask: "fill"; page: string; id: string; fields: PageField[]; elsewhere?: boolean }
  | { ask: "open" }
  | { ask: "stands" };

/**
 * What it is told. `no_host` is the extension's own: the browser could not start the
 * app's command line at all, so nothing was said.
 */
export interface Answer {
  state: State | "no_host";
  /** Which of the two is behind, where they do not understand each other. */
  update?: "app" | "extension";
  logins?: Login[];
  /** The one of the logins that is to be filled in at once, without being listed. */
  at_once?: string;
  /** Whether the app's settings say that the only login for a page is filled in at once. */
  fills_at_once?: boolean;
  fills?: Fill[];
  opened?: boolean;
  problem?: Problem;
}
