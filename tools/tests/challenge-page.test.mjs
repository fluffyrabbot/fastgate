import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const challengeDir = resolve(__dirname, "../../challenge-page");
const indexHTML = readFileSync(resolve(challengeDir, "index.html"), "utf8");
const appSource = readFileSync(resolve(challengeDir, "app.js"), "utf8");
const webauthnSource = readFileSync(resolve(challengeDir, "webauthn-solver.js"), "utf8");

// Root package.json is not "type": "module"; stage the exact unmodified ES module
// sources into a temp directory with {"type":"module"} so relative ./webauthn-solver.js resolves cleanly.
const tmpModuleDir = mkdtempSync(join(tmpdir(), "fastgate-challenge-test-"));
writeFileSync(join(tmpModuleDir, "package.json"), JSON.stringify({ type: "module" }));
writeFileSync(join(tmpModuleDir, "app.js"), appSource);
writeFileSync(join(tmpModuleDir, "webauthn-solver.js"), webauthnSource);
const appURL = pathToFileURL(join(tmpModuleDir, "app.js"));
test.after(() => rmSync(tmpModuleDir, { recursive: true, force: true }));

function makeElement(tagName) {
  let innerHTMLWrites = 0;
  const el = {
    tagName: tagName.toUpperCase(),
    style: {},
    className: "",
    href: "",
    _text: "",
    children: [],
    get firstChild() {
      return this.children.length > 0 ? this.children[0] : null;
    },
    get textContent() {
      return this._text;
    },
    set textContent(v) {
      this._text = String(v);
      this.children = [];
    },
    get innerHTML() {
      return "";
    },
    set innerHTML(_v) {
      innerHTMLWrites++;
      throw new Error("innerHTML assignment is forbidden");
    },
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
      return child;
    },
    get innerHTMLWrites() {
      return innerHTMLWrites;
    }
  };
  return el;
}

function installDOM(href, options = {}) {
  const elements = {
    msg: makeElement("p"),
    fallback: makeElement("p"),
    "fallback-link": makeElement("a"),
    "noscript-link": makeElement("a")
  };
  const redirects = [];
  const fetchCalls = [];
  let platformChecks = 0;

  globalThis.window = {
    location: {
      href,
      origin: "https://example.test",
      replace(url) {
        redirects.push(url);
      }
    },
    crypto: globalThis.crypto,
    PublicKeyCredential: options.webauthnSupported
      ? {
          async isUserVerifyingPlatformAuthenticatorAvailable() {
            platformChecks++;
            return Boolean(options.hasPlatform);
          }
        }
      : undefined
  };

  globalThis.document = {
    getElementById(id) {
      return elements[id] || null;
    },
    createElement(tag) {
      return makeElement(tag);
    },
    createTextNode(text) {
      return { nodeType: 3, textContent: String(text) };
    },
    addEventListener() {}
  };

  globalThis.fetch = async (url, init = {}) => {
    fetchCalls.push({ url, init });
    if (options.fetchImpl) {
      return options.fetchImpl(url, init);
    }
    throw new Error("unexpected fetch: " + url);
  };

  return {
    elements,
    redirects,
    fetchCalls,
    get platformChecks() {
      return platformChecks;
    }
  };
}

function makeResponse({ status = 200, ok = status >= 200 && status < 300, headers = {}, body = {}, redirected = false, url = "" }) {
  const map = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    status,
    ok,
    redirected,
    url,
    headers: {
      get(k) {
        return map.get(k.toLowerCase()) ?? null;
      }
    },
    async json() {
      return body;
    }
  };
}

test("index.html does not eagerly load webauthn-solver.js and JS contains no innerHTML", () => {
  assert.doesNotMatch(indexHTML, /<script[^>]+webauthn-solver\.js/i);
  assert.match(indexHTML, /<script[^>]+src="app\.js"[^>]+type="module"/i);
  assert.doesNotMatch(appSource, /\.innerHTML\b/);
  assert.doesNotMatch(appSource, /\bua_hints\b/);
  assert.doesNotMatch(webauthnSource, /\.innerHTML\b/);
  assert.doesNotMatch(webauthnSource, /hasPlatformAuthenticator/);
});

const env0 = installDOM("https://example.test/__uam/");
const app = await import(appURL.href);

test("safeReturnURL blocks XSS, protocol-relative, backslash, scheme, and control vectors", () => {
  installDOM("https://example.test/__uam/");
  const vectors = [
    `"><img src=x onerror=window.__xss=1>`,
    `javascript:alert(1)`,
    `data:text/html,<script>alert(1)</script>`,
    `//evil.com/path`,
    `/\\evil.com/path`,
    `/%5Cevil.com`,
    `/%2F%2Fevil.com`,
    `https://evil.com/ok`,
    `/ok\nSet-Cookie:x=1`,
    `/ok\x00evil`,
    `/ok%0d%0aevil`,
    `/ok\x7fevil`,
    `/%zz`,
    `not-relative`,
    ""
  ];
  for (const v of vectors) {
    assert.equal(app.safeReturnURL(v), "/", `vector should sanitize to /: ${JSON.stringify(v)}`);
  }
  assert.equal(app.safeReturnURL("/dashboard?tab=1&x=2"), "/dashboard?tab=1&x=2");
  assert.equal(app.safeReturnURL("/safe/%23hash/%3Fquery?x=a%2Bb"), "/safe/%23hash/%3Fquery?x=a%2Bb");
  assert.ok(env0);
});

test("FG-01: >4KB XSS u vector forcing nonce 400 never uses innerHTML and sanitizes href to /", async () => {
  const payload = encodeURIComponent(`"><img src=x onerror=window.__xss=1>` + "A".repeat(4200));
  const dom = installDOM(`https://example.test/__uam/?u=${payload}`, {
    webauthnSupported: false,
    fetchImpl: async (url) => {
      assert.equal(url, "/v1/challenge/nonce");
      return makeResponse({ status: 400, ok: false, body: { error: "too_large" } });
    }
  });
  await app.start();
  assert.equal(dom.elements.msg.innerHTMLWrites, 0);
  assert.equal(dom.elements["fallback-link"].href, "/");
  assert.equal(dom.elements["noscript-link"].href, "/");
  const retryLink = dom.elements.msg.children.find(c => c.tagName === "A");
  assert.ok(retryLink, "expected retry <a> element");
  assert.equal(retryLink.href, "/");
  assert.equal(retryLink.textContent, "Try again");
});

test("supports both ?u= and ?return_url= and sends no ua_hints with single JSON redirect", async () => {
  for (const param of ["u", "return_url"]) {
    const dom = installDOM(`https://example.test/__uam/?${param}=%2Fapp%2Fhome%3Fok%3D1`, {
      webauthnSupported: false,
      fetchImpl: async (url, init) => {
        if (url === "/v1/challenge/nonce") {
          const body = JSON.parse(init.body);
          assert.equal(body.return_url, "/app/home?ok=1");
          assert.equal(init.headers.Accept, "application/json");
          return makeResponse({
            status: 200,
            headers: { "Content-Type": "application/json" },
            body: {
              challenge_id: "cid-123",
              nonce: Buffer.alloc(16, 1).toString("base64url"),
              difficulty_bits: 1,
              return_url: "/app/home?ok=1"
            }
          });
        }
        if (url === "/v1/challenge/complete") {
          const body = JSON.parse(init.body);
          assert.equal("ua_hints" in body, false, "ua_hints must not be sent");
          assert.equal(init.headers.Accept, "application/json");
          return makeResponse({
            status: 200,
            headers: { "Content-Type": "application/json" },
            body: { ok: true, redirect_url: "/app/home?ok=1" }
          });
        }
        throw new Error("unexpected URL: " + url);
      }
    });

    await app.start();
    assert.deepEqual(dom.fetchCalls.map(c => c.url), ["/v1/challenge/nonce", "/v1/challenge/complete"]);
    assert.deepEqual(dom.redirects, ["/app/home?ok=1"]);
    assert.equal(dom.elements["fallback-link"].href, "/app/home?ok=1");
  }
});

test("FG-03: malicious redirect_url in JSON completion is sanitized to /", async () => {
  const dom = installDOM("https://example.test/__uam/?u=%2Fok", {
    webauthnSupported: false,
    fetchImpl: async (url) => {
      if (url === "/v1/challenge/nonce") {
        return makeResponse({
          headers: { "Content-Type": "application/json" },
          body: {
            challenge_id: "cid",
            nonce: Buffer.alloc(16, 2).toString("base64url"),
            difficulty_bits: 1,
            return_url: "/ok"
          }
        });
      }
      return makeResponse({
        headers: { "Content-Type": "application/json" },
        body: { ok: true, redirect_url: "javascript:alert(1)" }
      });
    }
  });
  await app.start();
  assert.deepEqual(dom.redirects, ["/"]);
});

test("H05: supported browser checks platform authenticator once and dynamically imports solver", async () => {
  const dom = installDOM("https://example.test/__uam/?u=%2Fwa", {
    webauthnSupported: true,
    hasPlatform: true,
    fetchImpl: async (url, init) => {
      if (url === "/v1/challenge/webauthn") {
        assert.equal(init.headers.Accept, "application/json");
        return makeResponse({
          headers: { "Content-Type": "application/json" },
          body: {
            challenge_id: "AAAAAAAAAAAAAAAAAAAAAA",
            return_url: "/wa",
            publicKey: {
              challenge: Buffer.alloc(16, 3).toString("base64url"),
              rp: { id: "example.test", name: "Test" },
              user: { id: Buffer.alloc(16, 4).toString("base64url"), name: "anon", displayName: "Anon" },
              pubKeyCredParams: [{ type: "public-key", alg: -7 }],
              authenticatorSelection: {},
              attestation: "direct"
            }
          }
        });
      }
      if (url.startsWith("/v1/challenge/complete/webauthn?challenge_id=")) {
        assert.equal(init.headers.Accept, "application/json");
        return makeResponse({
          headers: { "Content-Type": "application/json" },
          body: { ok: true, redirect_url: "/wa" }
        });
      }
      throw new Error("unexpected URL: " + url);
    }
  });

  const origNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      credentials: {
        async create() {
          return {
            id: "cred1",
            rawId: new Uint8Array([1, 2]).buffer,
            type: "public-key",
            response: {
              attestationObject: new Uint8Array([3, 4]).buffer,
              clientDataJSON: new Uint8Array([5, 6]).buffer
            }
          };
        }
      }
    }
  });
  try {
    await app.start();
  } finally {
    if (origNavigatorDesc) Object.defineProperty(globalThis, "navigator", origNavigatorDesc);
    else delete globalThis.navigator;
  }

  assert.equal(dom.platformChecks, 1);
  assert.deepEqual(dom.redirects, ["/wa"]);
});

test("NGINX unescaped ?u= preserves query parameters after &", async () => {
  let seenReturnURL = "";
  const dom = installDOM("https://example.test/__uam/?u=/search?a=1&b=2", {
    webauthnSupported: false,
    fetchImpl: async (url, init) => {
      if (url === "/v1/challenge/nonce") {
        const body = JSON.parse(init.body);
        seenReturnURL = body.return_url;
        return makeResponse({
          headers: { "Content-Type": "application/json" },
          body: {
            challenge_id: "cid-q",
            nonce: Buffer.alloc(16, 3).toString("base64url"),
            difficulty_bits: 1,
            return_url: body.return_url
          }
        });
      }
      return makeResponse({
        headers: { "Content-Type": "application/json" },
        body: { ok: true, redirect_url: seenReturnURL }
      });
    }
  });
  await app.start();
  assert.equal(seenReturnURL, "/search?a=1&b=2");
  assert.deepEqual(dom.redirects, ["/search?a=1&b=2"]);
});
