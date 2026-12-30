const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;

export function safeReturnURL(raw) {
  if (typeof raw !== "string" || raw.length === 0) {
    return "/";
  }
  if (CONTROL_CHARS_RE.test(raw) || !raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) {
    return "/";
  }
  let decoded;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return "/";
  }
  if (
    CONTROL_CHARS_RE.test(decoded) ||
    decoded.includes("\\") ||
    decoded.startsWith("//") ||
    decoded.includes("://")
  ) {
    return "/";
  }
  try {
    const u = new URL(raw, window.location.origin);
    if (u.origin !== window.location.origin) {
      return "/";
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return "/";
    }
    const out = u.pathname + u.search;
    if (!out.startsWith("/") || out.startsWith("//") || out.includes("\\") || CONTROL_CHARS_RE.test(out)) {
      return "/";
    }
    return out;
  } catch {
    return "/";
  }
}

function qs(name, urlStr) {
  const url = urlStr || window.location.href;
  const rx = new RegExp("[?&]" + name.replace(/[[\]]/g, "\\$&") + "(=([^&#]*)|&|#|$)");
  const m = rx.exec(url);
  if (!m) return null;
  if (!m[2]) return "";
  try {
    return decodeURIComponent(m[2].replace(/\+/g, " "));
  } catch {
    return "";
  }
}

function $(id) {
  return document.getElementById(id);
}

function clearEl(el) {
  el.textContent = "";
  while (el.firstChild) {
    el.removeChild(el.firstChild);
  }
}

function showFallback() {
  const fb = $("fallback");
  if (fb && fb.style) {
    fb.style.display = "block";
  }
}

function setMsg(text) {
  const msg = $("msg");
  if (msg) {
    clearEl(msg);
    msg.textContent = String(text);
  }
  showFallback();
}

function setMsgNodes(...nodes) {
  const msg = $("msg");
  if (msg) {
    clearEl(msg);
    for (const node of nodes) {
      msg.appendChild(typeof node === "string" ? document.createTextNode(node) : node);
    }
  }
  showFallback();
}

function makeLink(label, href) {
  const a = document.createElement("a");
  a.href = safeReturnURL(href);
  a.textContent = label;
  return a;
}

function makeMono(text) {
  const span = document.createElement("span");
  span.className = "mono";
  span.textContent = String(text);
  return span;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function setFallbackHref(u) {
  const safe = safeReturnURL(u);
  const a = $("fallback-link");
  if (a) a.href = safe;
  const b = $("noscript-link");
  if (b) b.href = safe;
}

function supportsWebAuthn() {
  return typeof window.PublicKeyCredential !== "undefined" &&
    typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === "function";
}

async function hasPlatformAuthenticator() {
  if (!supportsWebAuthn()) return false;
  try {
    return Boolean(await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
  } catch {
    return false;
  }
}

function b64urlToBytes(b64) {
  let s = b64.replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4;
  if (pad) s += "=".repeat(4 - pad);
  const str = atob(s);
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i);
  return out;
}

function sha256(buf) {
  return crypto.subtle.digest("SHA-256", buf).then(x => new Uint8Array(x));
}

function concatNonceSolution(nonceBytes, solution) {
  const b = new Uint8Array(nonceBytes.length + 4);
  b.set(nonceBytes, 0);
  b[nonceBytes.length + 0] = (solution >>> 24) & 0xff;
  b[nonceBytes.length + 1] = (solution >>> 16) & 0xff;
  b[nonceBytes.length + 2] = (solution >>> 8) & 0xff;
  b[nonceBytes.length + 3] = (solution >>> 0) & 0xff;
  return b;
}

function leadingZeroBits(bytes) {
  let n = 0;
  for (let i = 0; i < bytes.length; i++) {
    const by = bytes[i];
    for (let j = 7; j >= 0; j--) {
      if (((by >> j) & 1) === 0) n++;
      else return n;
    }
  }
  return n;
}

async function solvePow(nonceB64, bits) {
  const nonce = b64urlToBytes(nonceB64);
  let solution = 0;
  let iter = 0;
  while (true) {
    const buf = concatNonceSolution(nonce, solution >>> 0);
    const hash = await sha256(buf);
    if (leadingZeroBits(hash) >= bits) return solution >>> 0;
    solution = (solution + 1) >>> 0;
    if (++iter % 4000 === 0) await sleep(0);
  }
}

async function postJSON(path, body) {
  return fetch(path, {
    method: "POST",
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    body: JSON.stringify(body)
  });
}

async function countdown(seconds) {
  const end = Date.now() + seconds * 1000;
  while (true) {
    const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
    setMsgNodes("The gate is busy. Retrying in ", makeMono(left + "s"), "…");
    if (left <= 0) break;
    await sleep(250);
  }
}

function returnURLParam() {
  // NGINX forwards raw $request_uri unescaped into ?u=/path?a=1&b=2, whereas
  // integrated mode URL-encodes it as ?u=%2Fpath%3Fa%3D1%26b%3D2.
  const raw = /[?&]u=(\/[^#]*)/.exec(window.location.href);
  return raw ? raw[1] : (qs("u") ?? qs("return_url"));
}

export async function start() {
  if (!window.crypto || !window.crypto.subtle) {
    setMsgNodes("Your browser is missing required crypto APIs. Please update or ", makeLink("try again", "/"), ".");
    return;
  }

  const initialReturnUrl = safeReturnURL(returnURLParam() || "/");
  setFallbackHref(initialReturnUrl);

  try {
    let retURL = initialReturnUrl;

    if (supportsWebAuthn()) {
      try {
        const hasPlatform = await hasPlatformAuthenticator();
        if (hasPlatform) {
          setMsg("Authenticating with your device...");
          const { solveWebAuthnChallenge } = await import("./webauthn-solver.js");
          await solveWebAuthnChallenge(retURL, setMsg, safeReturnURL);
          return;
        }
      } catch (webauthnError) {
        if (typeof console !== "undefined" && console.log) {
          console.log("WebAuthn failed, falling back to PoW:", webauthnError);
        }
      }
    }

    for (;;) {
      const nonceRes = await postJSON("/v1/challenge/nonce", { return_url: retURL });
      if (nonceRes.status === 429) {
        const ra = parseInt((nonceRes.headers && nonceRes.headers.get("Retry-After")) || "2", 10);
        await countdown(isFinite(ra) && ra > 0 ? ra : 2);
        continue;
      }
      if (!nonceRes.ok) {
        setMsgNodes("Could not start the check. ", makeLink("Try again", retURL), ".");
        return;
      }
      const data = await nonceRes.json();
      if (data && typeof data.return_url === "string" && data.return_url.length) {
        retURL = safeReturnURL(data.return_url);
        setFallbackHref(retURL);
      }

      setMsg("Verifying… this should be quick.");
      const solution = await solvePow(String(data.nonce), Number(data.difficulty_bits || 16));

      const compRes = await postJSON("/v1/challenge/complete", {
        challenge_id: String(data.challenge_id),
        nonce: String(data.nonce),
        solution: solution >>> 0,
        return_url: retURL
      });

      const contentType = (compRes.headers && compRes.headers.get("Content-Type")) || "";
      if (compRes.ok && contentType.includes("application/json")) {
        const payload = await compRes.json().catch(() => null);
        if (payload && payload.ok === true) {
          const target = safeReturnURL(
            typeof payload.redirect_url === "string" && payload.redirect_url.length
              ? payload.redirect_url
              : retURL
          );
          window.location.replace(target);
          return;
        }
      } else if (compRes.status === 302 || compRes.redirected || compRes.ok) {
        let rawLoc = (compRes.headers && compRes.headers.get("Location")) || retURL;
        if (compRes.redirected && compRes.url) {
          try {
            const u = new URL(compRes.url, window.location.origin);
            rawLoc = u.origin === window.location.origin ? (u.pathname + u.search) : "/";
          } catch {
            rawLoc = "/";
          }
        }
        window.location.replace(safeReturnURL(rawLoc));
        return;
      }

      setMsgNodes("Could not verify your browser. ", makeLink("Try again", retURL), ".");
      return;
    }
  } catch (e) {
    if (typeof console !== "undefined" && console.error) {
      console.error(e);
    }
    setMsgNodes("Something went wrong. ", makeLink("Try again", initialReturnUrl), ".");
  }
}

if (typeof document !== "undefined" && document.addEventListener) {
  document.addEventListener("DOMContentLoaded", start);
}
