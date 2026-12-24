// The Cloudflare Worker behind repo.nativewarden.app (README.md): NativeWarden's package
// repositories, one for apt (Debian, Ubuntu) and one for dnf and zypper (Fedora, openSUSE).
//
//   /apt/dists/stable/…              apt's index files
//   /apt/pool/<tag>/<asset>          a .deb, as apt's index names it
//   /rpm/repodata/…                  the rpm repository's index files
//   /rpm/packages/<tag>/<asset>      an .rpm, as that index names it
//   /rpm/nativewarden.repo           what dnf and zypper are given to add the repository
//   /nativewarden.asc, .gpg          the public key the index files and the .rpm are signed with
//   /                                the README's install steps
//
// Its own files are in the R2 bucket REPO, each under the path it is asked for without the
// leading slash: the index files, the key, and the packages of the latest release, which a
// release puts there (publish.sh) as it takes the release before out. The index names every
// release's packages. One that is not in the bucket is fetched from its release on GitHub
// and kept in the cache of the Cloudflare data center that served it, so a package manager
// talks to this host alone.
//
// A release's files do not change, so a package once fetched is served from the cache from
// then on. GitHub limits downloads per address, and the addresses Cloudflare fetches from,
// which every Worker shares, are often over that limit; asked again a moment later, GitHub
// mostly answers. A package GitHub keeps refusing is left to GitHub itself: the client is
// sent there, and counted against its own address.
//
// RELEASES may be set in the Worker's environment, and REPO be a stand-in, for a test.

const RELEASES = "https://github.com/hronro/nativewarden/releases/download/";
const README = "https://github.com/hronro/nativewarden/blob/master/linux/README.md#installing";

/** How long to wait before asking GitHub again for a file it refused, in milliseconds. */
const RETRY_DELAYS = [250, 500, 1000, 2000];

/** What a package manager's request may need answered; nothing else is sent to GitHub. */
const FORWARDED = ["range", "if-range", "if-none-match", "if-modified-since", "user-agent"];

/** The headers a cached package keeps. */
const KEPT = ["content-type", "content-length", "etag", "last-modified"];

/** For what never changes under its name: a package, and an index file named by its hash. */
const FOREVER = "public, max-age=31536000, immutable";

/**
 * The release asset, as `<tag>/<asset>`, that a package's path names; null for any other
 * path. Only a package named as its own release names it, so nothing else on GitHub can be
 * asked for through here.
 */
export function assetFor(path) {
  const match =
    path.match(/^\/apt\/pool\/(v(\d+\.\d+\.\d+))\/(nativewarden_\2_(?:amd64|arm64)\.deb)$/) ??
    path.match(/^\/rpm\/packages\/(v(\d+\.\d+\.\d+))\/(nativewarden-\2-\d+\.(?:x86_64|aarch64)\.rpm)$/);
  return match ? `${match[1]}/${match[3]}` : null;
}

/** Whether `path` is one the bucket's files are served under: plain names, in a repository. */
function isRepositoryPath(path) {
  if (path === "/nativewarden.asc" || path === "/nativewarden.gpg") return true;
  return (
    /^\/(?:apt|rpm)(?:\/[\w.+-]+)+$/.test(path) &&
    !path.split("/").some((part) => part === "." || part === "..")
  );
}

/** Whether the file at `path` is named by its own hash, so that the name never means another. */
function isNamedByHash(path) {
  return /\/by-hash\/SHA256\/[0-9a-f]{64}$/.test(path) || /^\/rpm\/repodata\/[0-9a-f]{64}-[\w.-]+$/.test(path);
}

/** Whether GitHub's answer means "not from you, not now" and not "no such file". */
function isRefusal(status) {
  return status === 403 || status === 429 || status >= 500;
}

function notFound() {
  return new Response("Not found\n", { status: 404 });
}

/** The request's headers named, as a fetch from GitHub carries them. */
function forwarded(request, names = FORWARDED) {
  const headers = new Headers();
  for (const name of names) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  return headers;
}

/**
 * A fetch from GitHub that follows its redirects here, asked again while GitHub refuses it,
 * up to a few times: its last answer. A request the Worker receives has the redirect mode
 * `manual`, which would hand GitHub's own redirect, to where a file is stored, to the client.
 */
async function fetchFromGitHub(url, init) {
  for (const delay of RETRY_DELAYS) {
    const response = await fetch(url, { ...init, redirect: "follow" });
    if (!isRefusal(response.status)) return response;
    await response.body?.cancel();
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
  return fetch(url, { ...init, redirect: "follow" });
}

/** When the bucket got a file, to the second, as HTTP's dates are. */
function modified(object) {
  return new Date(Math.floor(object.uploaded.getTime() / 1000) * 1000);
}

/** Whether the client says it has this very file already. */
function hasItAlready(request, object) {
  const tags = request.headers.get("if-none-match");
  if (tags !== null) {
    return tags.split(",").some((tag) => {
      const said = tag.trim().replace(/^W\//, "");
      return said === "*" || said === object.httpEtag;
    });
  }
  const since = Date.parse(request.headers.get("if-modified-since") ?? "");
  return !Number.isNaN(since) && modified(object).getTime() <= since;
}

/** The headers a file from the bucket is served with. */
function headersOf(object) {
  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("etag", object.httpEtag);
  headers.set("last-modified", modified(object).toUTCString());
  return headers;
}

/**
 * An index file or the key, from the bucket. Read afresh every time, so that a release is
 * seen as soon as the bucket has it; a client that has the file already is told so.
 */
async function serveIndex(request, bucket, path) {
  const key = path.slice(1);
  const object = bucket ? await (request.method === "HEAD" ? bucket.head(key) : bucket.get(key)) : null;
  if (!object) return notFound();
  const headers = headersOf(object);
  headers.set("cache-control", isNamedByHash(path) ? FOREVER : "no-cache");
  if (hasItAlready(request, object)) {
    await object.body?.cancel();
    return new Response(null, { status: 304, headers });
  }
  headers.set("content-length", String(object.size));
  return new Response(request.method === "HEAD" ? null : object.body, { headers });
}

/** A package of the latest release, from the bucket; null where the bucket does not have it. */
async function fromBucket(bucket, key, method) {
  if (!bucket) return null;
  const object = method === "HEAD" ? await bucket.head(key) : await bucket.get(key);
  if (!object) return null;
  const headers = headersOf(object);
  headers.set("content-length", String(object.size));
  return new Response(method === "HEAD" ? null : object.body, { headers });
}

/** The client sent to GitHub itself, which the Worker could not get the file from. */
function sendToGitHub(response, address) {
  response.body?.cancel();
  return Response.redirect(address, 302);
}

/** A package: from this data center's cache, the bucket, or its release on GitHub. */
async function servePackage(request, url, asset, env, ctx) {
  const cache = globalThis.caches?.default;
  // Under its address here: GitHub's own download links carry a signature that changes every
  // time, which no cache would match.
  const address = `${url.origin}${url.pathname}`;
  if (cache) {
    // The cache answers the client's range and conditions itself.
    const cached = await cache.match(new Request(address, { headers: forwarded(request) }));
    if (cached) return request.method === "HEAD" ? new Response(null, cached) : cached;
  }

  // For the cache, the whole file, whatever part of it the client asked for: it gets the
  // whole file too, which HTTP allows.
  const whole = cache !== undefined && request.method === "GET";
  let response = await fromBucket(env?.REPO, url.pathname.slice(1), request.method);
  if (!response) {
    const github = (env?.RELEASES ?? RELEASES) + asset;
    response = await fetchFromGitHub(github, {
      method: request.method,
      headers: whole ? forwarded(request, ["user-agent"]) : forwarded(request),
    });
    if (isRefusal(response.status)) return sendToGitHub(response, github);
  }
  if (!whole || response.status !== 200 || !response.body) return response;

  const headers = new Headers();
  for (const name of KEPT) {
    const value = response.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  // As long as the cache will: only a release's files replaced after it was published make
  // it wrong, and those are purged by hand.
  headers.set("cache-control", FOREVER);
  const [kept, sent] = response.body.tee();
  ctx.waitUntil(cache.put(address, new Response(kept, { headers })));
  return new Response(sent, { headers });
}

export default {
  async fetch(request, env, ctx) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const url = new URL(request.url);
    if (url.pathname === "/") return Response.redirect(README, 302);
    const asset = assetFor(url.pathname);
    if (asset) return servePackage(request, url, asset, env, ctx);
    if (isRepositoryPath(url.pathname)) return serveIndex(request, env?.REPO, url.pathname);
    return notFound();
  },
};
