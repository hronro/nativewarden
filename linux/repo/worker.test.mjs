// The Worker's (worker.js) own routing: index files and the latest release's packages from
// its bucket, older releases' packages from GitHub and then from the cache, and GitHub asked
// again while it refuses. GitHub is a stand-in fetch, the bucket a map, the cache another.
// The repositories are tried end to end, with real package managers, by test/try.sh.
//
// Usage: node --test linux/repo/worker.test.mjs
import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

import worker, { assetFor } from "./worker.js";

const HOST = "https://repo.example";
const DEB = "/apt/pool/v1.2.3/nativewarden_1.2.3_amd64.deb";
const RPM = "/rpm/packages/v1.2.3/nativewarden-1.2.3-1.x86_64.rpm";
const OLDER = "/apt/pool/v1.2.2/nativewarden_1.2.2_arm64.deb";
const BY_HASH = `/apt/dists/stable/main/binary-amd64/by-hash/SHA256/${"0a".repeat(32)}`;
const UPLOADED = new Date("2026-12-24T10:00:00.500Z");

/** R2, as far as the Worker uses it. */
function bucket(files) {
  const object = (key, withBody) => ({
    size: new TextEncoder().encode(files[key]).length,
    httpEtag: `"etag-of-${key}"`,
    uploaded: UPLOADED,
    writeHttpMetadata(headers) {
      headers.set("content-type", "application/octet-stream");
    },
    ...(withBody ? { body: new Response(files[key]).body } : {}),
  });
  return {
    get: async (key) => (key in files ? object(key, true) : null),
    head: async (key) => (key in files ? object(key, false) : null),
  };
}

/** GitHub: each fetch answered by the next of `statuses`, the last one repeated. */
function github(statuses) {
  const asked = [];
  globalThis.fetch = async (url, init) => {
    asked.push({ url: String(url), headers: Object.fromEntries(new Headers(init?.headers)) });
    const status = statuses[Math.min(asked.length, statuses.length) - 1];
    return new Response(status === 200 ? "from github" : "refused", {
      status,
      headers: { "content-type": "application/octet-stream", "set-cookie": "not kept" },
    });
  };
  return asked;
}

/** A data center's cache, as far as the Worker uses it. */
function cache() {
  const entries = new Map();
  globalThis.caches = {
    default: {
      async put(address, response) {
        entries.set(address, { headers: [...response.headers], body: await response.text() });
      },
      async match(request) {
        const entry = entries.get(request.url);
        return entry && new Response(entry.body, { headers: entry.headers });
      },
    },
  };
  return entries;
}

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
  delete globalThis.caches;
});

/** Asks the Worker, and waits for what it left to finish after answering. */
async function ask(path, env, init) {
  const waited = [];
  const ctx = { waitUntil: (promise) => waited.push(promise) };
  const response = await worker.fetch(new Request(HOST + path, init), env, ctx);
  const text = await response.text();
  await Promise.all(waited);
  return { response, text };
}

test("names a package only as its own release names it", () => {
  assert.equal(assetFor(DEB), "v1.2.3/nativewarden_1.2.3_amd64.deb");
  assert.equal(assetFor(RPM), "v1.2.3/nativewarden-1.2.3-1.x86_64.rpm");
  assert.equal(assetFor("/rpm/packages/v1.2.3/nativewarden-1.2.3-1.aarch64.rpm"), "v1.2.3/nativewarden-1.2.3-1.aarch64.rpm");
  assert.equal(assetFor("/apt/pool/v1.2.2/nativewarden_1.2.3_amd64.deb"), null, "another release's name");
  assert.equal(assetFor("/apt/pool/v1.2.3/nativewarden-1.2.3-1.x86_64.rpm"), null, "an .rpm among the .deb");
  assert.equal(assetFor("/apt/pool/v1.2.3/NativeWarden.dmg"), null, "not a package");
  assert.equal(assetFor("/apt/pool/v1.2.3-rc1/nativewarden_1.2.3_amd64.deb"), null, "a pre-release");
  assert.equal(assetFor("/apt/pool/v1.2.3/../v1.2.3/nativewarden_1.2.3_amd64.deb"), null);
});

test("serves an index file from the bucket, read afresh every time", async () => {
  const env = { REPO: bucket({ "apt/dists/stable/InRelease": "signed", "nativewarden.asc": "key" }) };
  const { response, text } = await ask("/apt/dists/stable/InRelease", env);
  assert.equal(response.status, 200);
  assert.equal(text, "signed");
  assert.equal(response.headers.get("cache-control"), "no-cache");
  assert.equal(response.headers.get("content-length"), "6");
  assert.equal(response.headers.get("last-modified"), "Thu, 24 Dec 2026 10:00:00 GMT");
  assert.equal((await ask("/nativewarden.asc", env)).text, "key");
});

test("serves an index file named by its hash as one that never changes", async () => {
  const env = { REPO: bucket({ [BY_HASH.slice(1)]: "packages", [`rpm/repodata/${"1b".repeat(32)}-primary.xml.gz`]: "primary" }) };
  for (const path of [BY_HASH, `/rpm/repodata/${"1b".repeat(32)}-primary.xml.gz`]) {
    const { response } = await ask(path, env);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "public, max-age=31536000, immutable");
  }
});

test("tells a client that has an index file already that it has", async () => {
  const env = { REPO: bucket({ "rpm/repodata/repomd.xml": "<repomd/>" }) };
  const path = "/rpm/repodata/repomd.xml";
  const same = [
    { "if-none-match": '"etag-of-rpm/repodata/repomd.xml"' },
    { "if-none-match": 'W/"other", W/"etag-of-rpm/repodata/repomd.xml"' },
    // The second the bucket got it in, though it got it half a second into that second.
    { "if-modified-since": "Thu, 24 Dec 2026 10:00:00 GMT" },
  ];
  for (const headers of same) {
    const { response, text } = await ask(path, env, { headers });
    assert.equal(response.status, 304, JSON.stringify(headers));
    assert.equal(text, "");
  }
  const changed = [
    { "if-none-match": '"another"' },
    { "if-modified-since": "Thu, 24 Dec 2026 09:59:59 GMT" },
    // What its name says wins over when it was fetched.
    { "if-none-match": '"another"', "if-modified-since": "Thu, 24 Dec 2026 10:00:00 GMT" },
  ];
  for (const headers of changed) {
    const { response, text } = await ask(path, env, { headers });
    assert.equal(response.status, 200, JSON.stringify(headers));
    assert.equal(text, "<repomd/>");
  }
});

test("answers a HEAD with the file's size and no body", async () => {
  const env = { REPO: bucket({ "rpm/nativewarden.repo": "[nativewarden]", [DEB.slice(1)]: "deb" }) };
  for (const [path, size] of [["/rpm/nativewarden.repo", "14"], [DEB, "3"]]) {
    const { response, text } = await ask(path, env, { method: "HEAD" });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-length"), size);
    assert.equal(text, "");
  }
});

test("has nothing but the repositories", async () => {
  const asked = github([200]);
  const env = { REPO: bucket({ "manifest.json": "{}", "apt/dists/stable/InRelease": "signed" }) };
  const none = [
    "/manifest.json",
    "/apt/dists/stable/Release",
    "/apt/dists/../../manifest.json",
    "/apt/dists/%2e%2e/%2e%2e/manifest.json",
    "/apt/pool/v1.2.3/NativeWarden.dmg",
    "/releases/download/v1.2.3/NativeWarden.dmg",
    "/apt",
    "/apt/",
  ];
  for (const path of none) {
    assert.equal((await ask(path, env)).response.status, 404, path);
  }
  assert.equal((await ask("/apt/dists/stable/InRelease", {})).response.status, 404, "without a bucket");
  assert.deepEqual(asked, []);
});

test("sends a visitor to the install steps, and takes nothing but reads", async () => {
  const { response } = await ask("/", {});
  assert.equal(response.status, 302);
  assert.match(response.headers.get("location"), /^https:\/\/github\.com\/hronro\/nativewarden\/.*README\.md#installing$/);
  const put = await ask("/apt/dists/stable/InRelease", {}, { method: "PUT", body: "mine" });
  assert.equal(put.response.status, 405);
  assert.equal(put.response.headers.get("allow"), "GET, HEAD");
});

test("serves the latest release's package from the bucket, not GitHub", async () => {
  const asked = github([500]);
  const env = { REPO: bucket({ [DEB.slice(1)]: "deb", [RPM.slice(1)]: "rpm!" }) };
  const deb = await ask(DEB, env);
  assert.equal(deb.response.status, 200);
  assert.equal(deb.text, "deb");
  assert.equal(deb.response.headers.get("content-length"), "3");
  assert.equal((await ask(RPM, env)).text, "rpm!");
  assert.deepEqual(asked, []);
});

test("fetches an older release's package from GitHub, asked again while it refuses", async () => {
  const asked = github([429, 403, 200]);
  const { response, text } = await ask(OLDER, { REPO: bucket({}) }, { headers: { cookie: "mine", range: "bytes=0-1" } });
  assert.equal(response.status, 200);
  assert.equal(text, "from github");
  assert.equal(asked.length, 3);
  assert.equal(asked[0].url, "https://github.com/hronro/nativewarden/releases/download/v1.2.2/nativewarden_1.2.2_arm64.deb");
  assert.deepEqual(asked[0].headers, { range: "bytes=0-1" }, "only what a download needs is passed on");
});

test("keeps a package in the cache, and serves it from there", async () => {
  const entries = cache();
  let asked = github([200]);
  const first = await ask(OLDER, { REPO: bucket({}) }, { headers: { range: "bytes=0-1" } });
  assert.equal(first.text, "from github");
  assert.equal(first.response.headers.get("cache-control"), "public, max-age=31536000, immutable");
  assert.equal(first.response.headers.get("set-cookie"), null);
  assert.deepEqual(asked[0].headers, {}, "the whole file is asked for, for the cache");
  assert.deepEqual([...entries.keys()], [HOST + OLDER]);

  asked = github([500]);
  const second = await ask(OLDER, { REPO: bucket({}) });
  assert.equal(second.response.status, 200);
  assert.equal(second.text, "from github");
  assert.deepEqual(asked, []);

  // The bucket's packages are kept there too, and need the bucket no more.
  const fromBucket = await ask(DEB, { REPO: bucket({ [DEB.slice(1)]: "deb" }) });
  assert.equal(fromBucket.text, "deb");
  assert.equal((await ask(DEB, { REPO: bucket({}) })).text, "deb");
  assert.deepEqual(asked, []);
});

test("sends the client to GitHub once GitHub keeps refusing", async () => {
  cache();
  const asked = github([429]);
  const { response } = await ask(OLDER, {});
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("location"), asked[0].url);
  assert.equal(asked.length, 5);
  assert.equal(await globalThis.caches.default.match(new Request(HOST + OLDER)), undefined, "a refusal is not kept");
});

test("passes GitHub's answer for a package it does not have, without asking again", async () => {
  cache();
  const asked = github([404]);
  const { response } = await ask(OLDER, {});
  assert.equal(response.status, 404);
  assert.equal(asked.length, 1);
  assert.equal(await globalThis.caches.default.match(new Request(HOST + OLDER)), undefined);
});

test("fetches from the stand-in for GitHub a test names", async () => {
  const asked = github([200]);
  await ask(OLDER, { RELEASES: "http://127.0.0.1:8781/releases/" });
  assert.equal(asked[0].url, "http://127.0.0.1:8781/releases/v1.2.2/nativewarden_1.2.2_arm64.deb");
});
