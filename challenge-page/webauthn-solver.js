// WebAuthn Solver - ES module lazy-loaded only when a platform authenticator is available.
// Uses the browser's WebAuthn API to create credentials with platform authenticators.

function base64urlToBuffer(base64url) {
  const base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (base64.length % 4)) % 4;
  const padded = base64 + "=".repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function bufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function requestWebAuthnChallenge(returnUrl) {
  const res = await fetch("/v1/challenge/webauthn", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    credentials: "include",
    body: JSON.stringify({ return_url: returnUrl })
  });

  if (!res.ok) {
    throw new Error("Failed to request challenge: " + res.status);
  }

  return await res.json();
}

async function createCredential(options) {
  const publicKey = {
    challenge: base64urlToBuffer(options.publicKey.challenge),
    rp: options.publicKey.rp,
    user: {
      id: base64urlToBuffer(options.publicKey.user.id),
      name: options.publicKey.user.name,
      displayName: options.publicKey.user.displayName
    },
    pubKeyCredParams: options.publicKey.pubKeyCredParams,
    authenticatorSelection: options.publicKey.authenticatorSelection,
    attestation: options.publicKey.attestation,
    timeout: options.publicKey.timeout || 60000
  };

  if (options.publicKey.excludeCredentials) {
    publicKey.excludeCredentials = options.publicKey.excludeCredentials.map(cred => ({
      type: cred.type,
      id: base64urlToBuffer(cred.id)
    }));
  }

  const credential = await navigator.credentials.create({ publicKey });
  if (!credential) {
    throw new Error("Credential creation failed");
  }
  return credential;
}

async function submitAttestation(challengeId, credential, returnUrl, sanitize) {
  const attestationObject = bufferToBase64url(credential.response.attestationObject);
  const clientDataJSON = bufferToBase64url(credential.response.clientDataJSON);

  const res = await fetch("/v1/challenge/complete/webauthn?challenge_id=" + encodeURIComponent(challengeId), {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    credentials: "include",
    body: JSON.stringify({
      id: credential.id,
      rawId: bufferToBase64url(credential.rawId),
      type: credential.type,
      response: {
        attestationObject: attestationObject,
        clientDataJSON: clientDataJSON
      }
    })
  });

  if (!res.ok) {
    if (res.status === 302) {
      const target = sanitize(res.headers.get("Location") || returnUrl || "/");
      window.location.replace(target);
      return true;
    }
    const error = await res.json().catch(() => ({ error: "unknown" }));
    throw new Error("Attestation failed: " + (error.error || res.status));
  }

  const contentType = (res.headers && res.headers.get("Content-Type")) || "";
  if (contentType.includes("application/json")) {
    const payload = await res.json().catch(() => null);
    if (!payload || payload.ok !== true) {
      throw new Error("Attestation response invalid");
    }
    const target = sanitize(
      typeof payload.redirect_url === "string" && payload.redirect_url.length
        ? payload.redirect_url
        : returnUrl
    );
    window.location.replace(target);
    return true;
  }

  let rawLoc = (res.headers && res.headers.get("Location")) || returnUrl || "/";
  if (res.redirected && res.url) {
    try {
      const u = new URL(res.url, window.location.origin);
      rawLoc = u.origin === window.location.origin ? (u.pathname + u.search) : "/";
    } catch {
      rawLoc = "/";
    }
  }
  window.location.replace(sanitize(rawLoc));
  return true;
}

export async function solveWebAuthnChallenge(returnUrl, setMsg, safeReturnURL) {
  const sanitize = typeof safeReturnURL === "function" ? safeReturnURL : () => "/";
  const safeInitial = sanitize(returnUrl);
  try {
    setMsg("Requesting authentication challenge...");
    const options = await requestWebAuthnChallenge(safeInitial);

    setMsg("Please authenticate using your device (Touch ID, Windows Hello, etc.)");
    const credential = await createCredential(options);

    setMsg("Verifying attestation...");
    const nextReturn = sanitize(options.return_url || safeInitial);
    await submitAttestation(options.challenge_id, credential, nextReturn, sanitize);
    return true;
  } catch (error) {
    if (typeof console !== "undefined" && console.error) {
      console.error("WebAuthn error:", error);
    }
    if (error && error.name === "NotAllowedError") {
      throw new Error("Authentication cancelled or timed out");
    } else if (error && error.name === "InvalidStateError") {
      throw new Error("Authenticator already registered");
    } else if (error && error.name === "NotSupportedError") {
      throw new Error("Authenticator not supported");
    }
    throw error;
  }
}
