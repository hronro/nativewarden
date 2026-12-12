// Submits a new extension version to the Chrome Web Store or Firefox Add-ons (AMO),
// run by the release workflow after publishing on GitHub. Submits for review and exits
// without waiting for store review to complete.
//
//     node publish.ts chrome  ZIP
//     node publish.ts firefox ZIP SOURCE [NOTES]
//
// ZIP is the store package built with `build.ts --store`.
// SOURCE is the source tarball that Mozilla's reviewers use to reproduce the build.
// NOTES are optional en-US release notes for the Firefox Add-ons listing.
//
// Store credentials are read from environment variables:
//
// - CHROME_WEB_STORE_SERVICE_ACCOUNT: JSON key for a Google Cloud service account linked
//   to the publisher account in the Chrome Web Store dashboard (Account) with Chrome Web
//   Store API access enabled.
// - CHROME_WEB_STORE_PUBLISHER: Publisher ID from the Chrome Web Store dashboard
//   (Publisher > Settings).
// - AMO_API_KEY and AMO_API_SECRET: JWT issuer and secret from
//   https://addons.mozilla.org/en-US/developers/addon/api/key/.
//
// The initial store listing and first version must be created manually in each store.
// Uses only built-in Node.js APIs so no third-party dependencies ever receive store keys.

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { firefoxId, numbered, version } from "./build.ts";

/** Chrome Web Store item ID (also matches the local unpacked extension ID). */
export const chromeItem = "fiecdogjilgghmpnbkkjfobbdhokkkim";

/** Store base URLs and polling timeouts (overridden by tests). */
export interface Places {
  chromeWebStore: string;
  addOns: string;
  pollMs: number;
  giveUpMs: number;
}
export const stores: Places = {
  chromeWebStore: "https://chromewebstore.googleapis.com",
  addOns: "https://addons.mozilla.org",
  pollMs: 5000,
  giveUpMs: 15 * 60 * 1000,
};

function base64url(data: Buffer | string): string {
  return Buffer.from(data).toString("base64url");
}

function sleep(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms));
}

/** Sends an HTTP request and parses the JSON response, throwing on non-2xx or invalid JSON. */
async function ask(what: string, url: string, init: RequestInit): Promise<Record<string, unknown>> {
  const answer = await fetch(url, init);
  const text = await answer.text();
  if (!answer.ok) throw new Error(`${what} failed: ${answer.status} ${answer.statusText}. ${text.slice(0, 2000)}`);
  if (text.trim() === "") return {};
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new Error(`${what} returned non-JSON response: ${text.slice(0, 500)}`);
  }
}

// MARK: Chrome Web Store

/** Google Cloud service account key JSON structure. */
interface ServiceAccount {
  client_email: string;
  private_key: string;
  private_key_id?: string;
  token_uri?: string;
}

/**
 * Exchanges a self-signed RS256 JWT for a 1-hour OAuth2 access token scoped to the Chrome
 * Web Store API.
 */
export async function googleToken(account: ServiceAccount): Promise<string> {
  const exchange = account.token_uri ?? "https://oauth2.googleapis.com/token";
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT", ...(account.private_key_id ? { kid: account.private_key_id } : {}) };
  const claim = {
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/chromewebstore",
    aud: exchange,
    iat: now,
    exp: now + 3600,
  };
  const signed = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claim))}`;
  const signature = crypto.createSign("RSA-SHA256").update(signed).sign(account.private_key);
  const answer = await ask("Google OAuth token exchange", exchange, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${signed}.${base64url(signature)}`,
    }),
  });
  if (typeof answer["access_token"] !== "string") throw new Error("Google OAuth response did not include an access_token.");
  return answer["access_token"];
}

/** Uploads the Chromium store zip to the Chrome Web Store and submits it for review. */
export async function toChromeWebStore(
  zip: Buffer,
  said: string,
  account: ServiceAccount,
  publisher: string,
  at: Places = stores,
): Promise<string> {
  const token = await googleToken(account);
  const auth = { authorization: `Bearer ${token}` };
  const item = `${at.chromeWebStore}/v2/publishers/${encodeURIComponent(publisher)}/items/${chromeItem}`;
  const uploaded = await ask(
    "Chrome Web Store upload",
    `${at.chromeWebStore}/upload/v2/publishers/${encodeURIComponent(publisher)}/items/${chromeItem}:upload`,
    { method: "POST", headers: { ...auth, "content-type": "application/zip" }, body: new Uint8Array(zip) },
  );
  let state = uploaded["uploadState"];
  // Poll until asynchronous upload processing finishes.
  const until = Date.now() + at.giveUpMs;
  while (state === "IN_PROGRESS") {
    if (Date.now() > until) throw new Error("Timed out waiting for Chrome Web Store upload to finish.");
    await sleep(at.pollMs);
    const status = await ask("Chrome Web Store upload status check", `${item}:fetchStatus`, { headers: auth });
    state = status["lastAsyncUploadState"];
  }
  if (state !== "SUCCEEDED") {
    throw new Error(`Chrome Web Store upload failed (${String(state)}): ${JSON.stringify(uploaded)}`);
  }
  // Verify the uploaded package version when returned synchronously.
  const crx = uploaded["crxVersion"];
  if (typeof crx === "string" && crx !== numbered(said)) {
    throw new Error(`Chrome Web Store reported version ${crx}, expected ${numbered(said)}.`);
  }
  const published = await ask("Chrome Web Store publish", `${item}:publish`, {
    method: "POST",
    headers: { ...auth, "content-type": "application/json" },
    body: JSON.stringify({ publishType: "DEFAULT_PUBLISH" }),
  });
  const now = String(published["state"]);
  if (!["PENDING_REVIEW", "PUBLISHED", "STAGED", "PUBLISHED_TO_TESTERS"].includes(now)) {
    throw new Error(`Chrome Web Store rejected submission (${now}): ${JSON.stringify(published)}`);
  }
  return now;
}

// MARK: Firefox Add-ons

/** Creates a 60-second HS256 JWT for authenticating with the Mozilla Add-ons API. */
export function addOnsToken(key: string, secret: string): string {
  const now = Math.floor(Date.now() / 1000);
  const signed = `${base64url(JSON.stringify({ alg: "HS256", typ: "JWT" }))}.${base64url(
    JSON.stringify({ iss: key, jti: crypto.randomUUID(), iat: now, exp: now + 60 }),
  )}`;
  return `${signed}.${base64url(crypto.createHmac("sha256", secret).update(signed).digest())}`;
}

/** Formats validation errors from an AMO upload response, one per line. */
function whatWasWrong(upload: Record<string, unknown>): string {
  const validation = upload["validation"] as { messages?: { type?: string; message?: string; file?: string }[] } | undefined;
  const lines = (validation?.messages ?? [])
    .filter((one) => one.type === "error")
    .map((one) => `- ${one.message ?? "?"}${one.file ? ` (${one.file})` : ""}`);
  return lines.length > 0 ? lines.join("\n") : JSON.stringify(validation ?? upload).slice(0, 2000);
}

/** Uploads the Firefox store zip and source archive to AMO and creates a new version for review. */
export async function toFirefoxAddOns(
  zip: Buffer,
  source: Buffer,
  said: string,
  key: string,
  secret: string,
  notes: string | undefined,
  at: Places = stores,
): Promise<string> {
  const api = `${at.addOns}/api/v5/addons`;
  const auth = () => ({ authorization: `JWT ${addOnsToken(key, secret)}` });
  const form = new FormData();
  form.append("upload", new Blob([new Uint8Array(zip)], { type: "application/zip" }), `nativewarden-${said}-firefox.zip`);
  form.append("channel", "listed");
  let upload = await ask("Firefox Add-ons upload", `${api}/upload/`, {
    method: "POST",
    headers: auth(),
    body: form,
  });
  const uuid = upload["uuid"];
  if (typeof uuid !== "string") throw new Error(`Firefox Add-ons upload response missing uuid: ${JSON.stringify(upload)}`);
  // Poll until Mozilla's automated validation completes.
  const until = Date.now() + at.giveUpMs;
  while (upload["processed"] !== true) {
    if (Date.now() > until) throw new Error("Timed out waiting for Firefox Add-ons to validate the upload.");
    await sleep(at.pollMs);
    upload = await ask("Firefox Add-ons upload status check", `${api}/upload/${uuid}/`, { headers: auth() });
  }
  if (upload["valid"] !== true) throw new Error(`Firefox Add-ons validation failed:\n${whatWasWrong(upload)}`);
  if (typeof upload["version"] === "string" && upload["version"] !== said) {
    throw new Error(`Firefox Add-ons reported version ${upload["version"]}, expected ${said}.`);
  }
  const addOn = `${api}/addon/${encodeURIComponent(firefoxId)}/versions/`;
  const made = new FormData();
  made.append("upload", uuid);
  made.append("source", new Blob([new Uint8Array(source)], { type: "application/gzip" }), `nativewarden-${said}-source.tar.gz`);
  const created = await ask("Firefox Add-ons version creation", addOn, { method: "POST", headers: auth(), body: made });
  const id = created["id"];
  // Release notes must be patched in a separate JSON request because the multipart version
  // endpoint does not accept them alongside the source archive.
  if (notes && (typeof id === "number" || typeof id === "string")) {
    try {
      await ask("Firefox Add-ons release notes update", `${addOn}${id}/`, {
        method: "PATCH",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify({ release_notes: { "en-US": notes } }),
      });
    } catch (failed) {
      console.warn(`::warning::Published to Firefox Add-ons without release notes: ${(failed as Error).message}`);
    }
  }
  return String(created["version"] ?? said);
}

// MARK: CLI entry point

function need(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}. See the header comment in publish.ts.`);
  return value;
}

async function main(): Promise<void> {
  const [store, zipFile, sourceFile, notes] = process.argv.slice(2);
  if (!zipFile || (store !== "chrome" && store !== "firefox") || (store === "firefox" && !sourceFile)) {
    throw new Error("Usage: node publish.ts chrome ZIP | node publish.ts firefox ZIP SOURCE [NOTES]");
  }
  const said = version();
  const zip = fs.readFileSync(path.resolve(zipFile));
  if (store === "chrome") {
    const account = JSON.parse(need("CHROME_WEB_STORE_SERVICE_ACCOUNT")) as ServiceAccount;
    const state = await toChromeWebStore(zip, said, account, need("CHROME_WEB_STORE_PUBLISHER"));
    console.log(`Submitted version ${said} to the Chrome Web Store (${chromeItem}): ${state}. It will publish after review.`);
  } else {
    const source = fs.readFileSync(path.resolve(sourceFile as string));
    const made = await toFirefoxAddOns(zip, source, said, need("AMO_API_KEY"), need("AMO_API_SECRET"), notes);
    console.log(`Submitted version ${made} to Firefox Add-ons (${firefoxId}). It will publish after review.`);
  }
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((failed: unknown) => {
    console.error(`::error::${(failed as Error).message}`);
    process.exit(1);
  });
}
