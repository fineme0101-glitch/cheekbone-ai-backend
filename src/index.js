const LIMITS = {
  completion: 25,
  theme: 20,
  blending: 20,
  symmetry: 15,
  harmony: 10,
  polish: 10
};

const SCHEMA = {
  type: "object",
  additionalProperties: false,
  properties: {
    makeupDetected: { type: "boolean" },
    completion: { type: "integer" },
    theme: { type: "integer" },
    blending: { type: "integer" },
    symmetry: { type: "integer" },
    harmony: { type: "integer" },
    polish: { type: "integer" },
    feedback: { type: "array", items: { type: "string" } }
  },
  required: ["makeupDetected", "completion", "theme", "blending", "symmetry", "harmony", "polish", "feedback"]
};

const EXTRA_PRODUCT_ID = "cheekbone_3_ai_tokens";
const PREMIUM_PRODUCT_ID = "cheekbone_premium_monthly";
const PREMIUM_BASE_PLAN_ID = "monthly";
const PREMIUM_MONTHLY_LIMIT = 10;
const FREE_MONTHLY_LIMIT = 2;
const EXTRA_TOKEN_PACK_SIZE = 3;

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Firebase-AppCheck",
    "Cache-Control": "no-store"
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders(), "Content-Type": "application/json" }
  });
}

function malaysiaMonthKey() {
  const d = new Date(Date.now() + 8 * 60 * 60 * 1000);
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
}

function b64url(input) {
  let bytes;
  if (typeof input === "string") {
    bytes = new TextEncoder().encode(input);
  } else if (input instanceof ArrayBuffer) {
    bytes = new Uint8Array(input);
  } else if (ArrayBuffer.isView(input)) {
    bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  } else {
    throw new TypeError("Unsupported input for b64url encoding.");
  }
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function pemToArrayBuffer(pem) {
  const body = pem.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, "");
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}

async function getServiceAccount(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON secret is missing.");
  return JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
}

async function getGoogleAccessToken(env) {
  const account = await getServiceAccount(env);
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = b64url(JSON.stringify({
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/androidpublisher https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));
  const unsigned = `${header}.${claims}`;
  const key = await crypto.subtle.importKey(
    "pkcs8", pemToArrayBuffer(account.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  const assertion = `${unsigned}.${b64url(signature)}`;
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion })
  });
  const data = await response.json();
  if (!response.ok || !data.access_token) throw new Error(data.error_description || "Google service authorization failed.");
  return data.access_token;
}

async function authenticateFirebase(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const idToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!idToken) throw new Error("Authentication required.");
  if (!env.FIREBASE_WEB_API_KEY) throw new Error("FIREBASE_WEB_API_KEY secret is missing.");
  const response = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idToken })
  });
  const data = await response.json();
  const uid = data?.users?.[0]?.localId;
  if (!response.ok || !uid) throw new Error("Firebase authentication failed.");
  return uid;
}

async function getFirebaseAccount(env, request) {
  const idToken = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/, "");
  const response = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken })
  });
  const data = await response.json();
  const user = data?.users?.[0];
  if (!response.ok || !user?.localId || !user?.email) throw new Error("Could not verify the Google account email.");
  return user;
}

async function handleEmailRestrictionCheck(request, env, accessToken) {
  const account = await getFirebaseAccount(env, request);
  const emailHash = await sha256Hex(String(account.email).trim().toLowerCase());
  const block = await firestoreGet(env, accessToken, `deletedEmailBlocks/${emailHash}`);
  const blockedUntilMs = Number(decodeFields(block).blockedUntilMs || 0);
  if (blockedUntilMs > Date.now()) return json({ allowed: false, blockedUntilMs, remainingDays: Math.ceil((blockedUntilMs - Date.now()) / 86400000), error: "This email cannot register a new Cheekbone Studio account until the 90-day deletion restriction expires." }, 403);
  return json({ allowed: true });
}


async function cancelPremiumForDeletion(env, accessToken, uid) {
  const queryUrl = `${firestoreBase(env)}:runQuery`;
  const queryResponse = await fetch(queryUrl, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ structuredQuery: {
      from: [{ collectionId: "playSubscriptionTokens" }],
      where: { fieldFilter: { field: { fieldPath: "ownerUid" }, op: "EQUAL", value: { stringValue: uid } } },
      limit: 20
    } })
  });
  const queryData = await queryResponse.json();
  if (!queryResponse.ok) throw new Error(queryData.error?.message || "Could not check Google Play Premium subscription.");
  const docs = (queryData || []).map(x => x.document).filter(Boolean);
  for (const doc of docs) {
    const fields = decodeFields(doc);
    if (fields.productId !== PREMIUM_PRODUCT_ID) continue;
    const purchaseToken = fields.purchaseToken;
    if (!purchaseToken) throw new Error("Premium cancellation is not configured for this account. Contact support before deleting your account.");
    const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;
    if (!packageName) throw new Error("GOOGLE_PLAY_PACKAGE_NAME is missing.");
    const stateUrl = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/subscriptionsv2/tokens/${encodeURIComponent(purchaseToken)}`;
    const stateResponse = await fetch(stateUrl, { headers: { Authorization: `Bearer ${accessToken}` } });
    const stateData = await stateResponse.json();
    if (!stateResponse.ok) throw new Error(stateData.error?.message || "Could not verify Premium status. Account deletion was paused.");
    const activeStates = new Set(["SUBSCRIPTION_STATE_ACTIVE", "SUBSCRIPTION_STATE_IN_GRACE_PERIOD"]);
    if (activeStates.has(stateData.subscriptionState)) {
      const cancelUrl = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/subscriptions/${encodeURIComponent(PREMIUM_PRODUCT_ID)}/tokens/${encodeURIComponent(purchaseToken)}:cancel`;
      const cancelResponse = await fetch(cancelUrl, {
        method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify({})
      });
      if (!cancelResponse.ok) {
        const cancelData = await cancelResponse.json().catch(() => ({}));
        throw new Error(cancelData.error?.message || "Google Play could not cancel Premium renewal. Account deletion was paused.");
      }
    }
    // Remove the purchase-token mapping after Google confirms cancellation or the subscription is already inactive.
    const deleteLedger = await fetch(doc.name, { method: "DELETE", headers: { Authorization: `Bearer ${accessToken}` } });
    if (!deleteLedger.ok && deleteLedger.status !== 404) throw new Error("Could not finalize Premium account cleanup.");
  }
}

async function deleteOwnedPublicLooks(env, accessToken, uid) {
  const base = firestoreBase(env);
  for (const fieldPath of ["ownerId", "userId"]) {
    const response = await fetch(`${base}:runQuery`, {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ structuredQuery: {
        from: [{ collectionId: "publicLooks" }],
        where: { fieldFilter: { field: { fieldPath }, op: "EQUAL", value: { stringValue: uid } } },
        limit: 500
      } })
    });
    const rows = await response.json();
    if (!response.ok) throw new Error(rows.error?.message || "Could not locate shared looks for deletion.");
    for (const row of rows || []) {
      if (!row.document?.name) continue;
      const del = await fetch(row.document.name, { method: "DELETE", headers: { Authorization: `Bearer ${accessToken}` } });
      if (!del.ok && del.status !== 404) throw new Error("Could not delete one or more shared makeup looks.");
    }
  }
}

async function handleAccountDeletion(request, env, accessToken, uid, body) {
  if (body.confirmation !== "DELETE_MY_ACCOUNT") return json({ error: "Explicit account deletion confirmation is required." }, 400);
  const account = await getFirebaseAccount(env, request);
  if (account.localId !== uid) return json({ error: "Authenticated account mismatch." }, 403);
  const emailHash = await sha256Hex(String(account.email).trim().toLowerCase());
  const blockPath = `deletedEmailBlocks/${emailHash}`;
  const now = Date.now();
  const until = now + 90 * 24 * 60 * 60 * 1000;
  // Write the anti-abuse tombstone first, so a later failure cannot allow token reuse.
  const blockFields = firestoreFields({ emailHash, blockedUntilMs: until, createdAt: now, reason: "user_requested_account_deletion" });
  const blockResponse = await fetch(`${firestoreBase(env)}/${blockPath}`, {
    method: "PATCH", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify({ fields: blockFields })
  });
  if (!blockResponse.ok) { const err = await blockResponse.json().catch(() => ({})); throw new Error(err.error?.message || "Could not register the 90-day re-registration restriction."); }
  // Cancel auto-renewal before deleting account data. Any failure stops deletion.
  await cancelPremiumForDeletion(env, accessToken, uid);
  // Delete all public community looks owned by this Firebase UID, regardless of monthly reset.
  await deleteOwnedPublicLooks(env, accessToken, uid);
  // Delete known account-owned documents, including the server-side wallet.
  const paths = [`users/${uid}/tokenWallet/main`, `users/${uid}`];
  for (const path of paths) {
    const deleteResponse = await fetch(`${documentName(env, path)}`, { method: "DELETE", headers: { Authorization: `Bearer ${accessToken}` } });
    if (!deleteResponse.ok && deleteResponse.status !== 404) {
      const err = await deleteResponse.json().catch(() => ({}));
      throw new Error(err.error?.message || `Could not delete account data (${path}).`);
    }
  }
  const idToken = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/, "");
  const authDelete = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:delete?key=${env.FIREBASE_WEB_API_KEY}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken })
  });
  const authResult = await authDelete.json().catch(() => ({}));
  if (!authDelete.ok) throw new Error(authResult.error?.message || "Firebase Authentication account deletion failed. The 90-day restriction remains active; contact support to complete deletion.");
  return json({ ok: true, reRegistrationBlockedUntil: until, restrictionDays: 90, message: "Account deleted. Re-registration with this email is restricted for 90 days." });
}

async function verifyFirebaseAppCheck(request, env, accessToken) {
  const appCheckToken = request.headers.get("X-Firebase-AppCheck") || "";
  if (!appCheckToken) throw new Error("Firebase App Check token is required.");
  const url = `https://firebaseappcheck.googleapis.com/v1beta/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID)}:verifyAppCheckToken`;
  const response = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ appCheckToken })
  });
  if (!response.ok) throw new Error("Firebase App Check verification failed.");
}

function firestoreBase(env) {
  if (!env.FIREBASE_PROJECT_ID) throw new Error("FIREBASE_PROJECT_ID is missing.");
  return `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
}

async function firestoreGet(env, accessToken, path, transaction) {
  const url = `${firestoreBase(env)}/${path}${transaction ? `?transaction=${encodeURIComponent(transaction)}` : ""}`;
  const response = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  if (response.status === 404) return null;
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || "Firestore read failed.");
  return data;
}

function fieldValue(value) {
  if (typeof value === "string") return { stringValue: value };
  if (typeof value === "boolean") return { booleanValue: value };
  if (Number.isInteger(value)) return { integerValue: String(value) };
  if (typeof value === "number") return { doubleValue: value };
  return { nullValue: null };
}

function firestoreFields(object) {
  return Object.fromEntries(Object.entries(object).map(([key, value]) => [key, fieldValue(value)]));
}

function decodeFields(document) {
  const fields = document?.fields || {};
  const out = {};
  for (const [key, value] of Object.entries(fields)) {
    if (value.integerValue !== undefined) out[key] = Number(value.integerValue);
    else if (value.doubleValue !== undefined) out[key] = Number(value.doubleValue);
    else if (value.stringValue !== undefined) out[key] = value.stringValue;
    else if (value.booleanValue !== undefined) out[key] = value.booleanValue;
    else if (value.timestampValue !== undefined) out[key] = value.timestampValue;
    else out[key] = null;
  }
  return out;
}

async function firestoreBegin(env, accessToken) {
  const response = await fetch(`${firestoreBase(env)}:beginTransaction`, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ options: { readWrite: {} } })
  });
  const data = await response.json();
  if (!response.ok || !data.transaction) throw new Error(data.error?.message || "Could not start Firestore transaction.");
  return data.transaction;
}

async function firestoreCommit(env, accessToken, transaction, writes) {
  const response = await fetch(`${firestoreBase(env)}:commit`, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ transaction, writes })
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || "Firestore transaction failed.");
  return data;
}

function documentName(env, path) {
  // Full REST URL: use for fetch() GET/PATCH/DELETE requests.
  return `${firestoreBase(env)}/${path}`;
}

function firestoreResourceName(env, path) {
  // Firestore commit writes require a resource name, not an HTTPS URL.
  if (!env.FIREBASE_PROJECT_ID) throw new Error("FIREBASE_PROJECT_ID is missing.");
  return `projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${path}`;
}

async function transactWallet(env, accessToken, uid, mutator, extraReads = []) {
  const walletPath = `users/${uid}/tokenWallet/main`;
  for (let attempt = 0; attempt < 3; attempt++) {
    const transaction = await firestoreBegin(env, accessToken);
    try {
      const [walletDoc, ...otherDocs] = await Promise.all([
        firestoreGet(env, accessToken, walletPath, transaction),
        ...extraReads.map(path => firestoreGet(env, accessToken, path, transaction))
      ]);
      const current = walletDoc ? decodeFields(walletDoc) : {};
      const wallet = {
        extraTokens: Number(current.extraTokens || 0),
        monthKey: current.monthKey || malaysiaMonthKey(),
        freeMonthlyUsed: Number(current.freeMonthlyUsed || 0),
        premiumMonthlyUsed: Number(current.premiumMonthlyUsed || 0),
        premiumExpiryMs: Number(current.premiumExpiryMs || 0),
        updatedAt: Date.now()
      };
      const result = await mutator(wallet, otherDocs);
      if (result?.noWrite) return { wallet, result };
      const walletFields = firestoreFields(wallet);
      const writes = [{
        update: { name: firestoreResourceName(env, walletPath), fields: walletFields },
        updateMask: { fieldPaths: Object.keys(walletFields) }
      }, ...(result?.writes || [])];
      await firestoreCommit(env, accessToken, transaction, writes);
      return { wallet, result };
    } catch (error) {
      // Firestore may reject a concurrent transaction. Retry a few times.
      if (attempt === 2) throw error;
    }
  }
  throw new Error("Wallet transaction could not be completed.");
}

function resetMonthly(wallet) {
  const month = malaysiaMonthKey();
  if (wallet.monthKey !== month) {
    wallet.monthKey = month;
    wallet.freeMonthlyUsed = 0;
    wallet.premiumMonthlyUsed = 0;
  }
  return wallet;
}

function walletView(wallet) {
  resetMonthly(wallet);
  const premiumActive = wallet.premiumExpiryMs > Date.now();
  const monthlyLimit = premiumActive ? PREMIUM_MONTHLY_LIMIT : FREE_MONTHLY_LIMIT;
  const monthlyUsed = premiumActive ? wallet.premiumMonthlyUsed : wallet.freeMonthlyUsed;
  const monthlyRemaining = Math.max(0, monthlyLimit - monthlyUsed);
  return {
    premiumActive,
    isPremium: premiumActive,
    premiumExpiryMs: wallet.premiumExpiryMs,
    extraTokens: wallet.extraTokens,
    monthlyLimit,
    monthlyUsed,
    monthlyRemaining,
    monthlyEvaluationsRemaining: monthlyRemaining,
    monthKey: wallet.monthKey
  };
}

async function walletResponse(env, accessToken, uid) {
  const { wallet } = await transactWallet(env, accessToken, uid, async wallet => {
    resetMonthly(wallet);
    return {};
  });
  return walletView(wallet);
}

async function reserveEvaluationCredit(env, accessToken, uid) {
  const { wallet, result } = await transactWallet(env, accessToken, uid, async wallet => {
    resetMonthly(wallet);
    if (wallet.premiumExpiryMs > Date.now() && wallet.premiumMonthlyUsed < PREMIUM_MONTHLY_LIMIT) {
      wallet.premiumMonthlyUsed++;
      return { source: "premium" };
    }
    if (wallet.freeMonthlyUsed < FREE_MONTHLY_LIMIT) {
      wallet.freeMonthlyUsed++;
      return { source: "free" };
    }
    if (wallet.extraTokens > 0) {
      wallet.extraTokens--;
      return { source: "extra" };
    }
    throw new Error("No AI Judge evaluations remaining. Please subscribe or buy extra tokens.");
  });
  return { source: result.source, wallet: walletView(wallet) };
}

async function refundEvaluationCredit(env, accessToken, uid, source) {
  await transactWallet(env, accessToken, uid, async wallet => {
    if (source === "premium") wallet.premiumMonthlyUsed = Math.max(0, wallet.premiumMonthlyUsed - 1);
    else if (source === "free") wallet.freeMonthlyUsed = Math.max(0, wallet.freeMonthlyUsed - 1);
    else if (source === "extra") wallet.extraTokens++;
    return {};
  });
}

async function handleTokenPurchase(env, accessToken, uid, body) {
  const token = String(body.purchaseToken || "");
  if (!token) return json({ error: "Purchase token is required." }, 400);
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;
  if (!packageName) throw new Error("GOOGLE_PLAY_PACKAGE_NAME is missing.");
  const url = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/products/${encodeURIComponent(EXTRA_PRODUCT_ID)}/tokens/${encodeURIComponent(token)}`;
  const response = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  const data = await response.json();
  if (!response.ok || data.purchaseState !== 0) throw new Error(data.error?.message || "Google Play token purchase is not valid.");
  const tokenHash = await sha256Hex(token);
  const ledgerPath = `playPurchaseTokens/${tokenHash}`;
  const { wallet } = await transactWallet(env, accessToken, uid, async wallet => {
    const existing = await firestoreGet(env, accessToken, ledgerPath);
    if (existing) throw new Error("This purchase token has already been used.");
    wallet.extraTokens += EXTRA_TOKEN_PACK_SIZE;
    return { writes: [{
      update: {
        name: firestoreResourceName(env, ledgerPath),
        fields: firestoreFields({ ownerUid: uid, productId: EXTRA_PRODUCT_ID, tokenHash, createdAt: Date.now() })
      }
    }] };
  });
  return json({ ok: true, addedTokens: EXTRA_TOKEN_PACK_SIZE, wallet: walletView(wallet) });
}

async function handlePremiumVerification(env, accessToken, uid, body) {
  const token = String(body.purchaseToken || "");
  if (!token) return json({ error: "Purchase token is required." }, 400);
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;
  if (!packageName) throw new Error("GOOGLE_PLAY_PACKAGE_NAME is missing.");
  const url = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/subscriptionsv2/tokens/${encodeURIComponent(token)}`;
  const response = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || "Google Play subscription verification failed.");
  const active = data.subscriptionState === "SUBSCRIPTION_STATE_ACTIVE" || data.subscriptionState === "SUBSCRIPTION_STATE_IN_GRACE_PERIOD";
  if (!active) throw new Error("Premium subscription is not active.");
  const line = (data.lineItems || []).find(x => x.productId === PREMIUM_PRODUCT_ID);
  if (!line) throw new Error("Premium product does not match.");
  const expiry = Date.parse(line.expiryTime || "");
  if (!Number.isFinite(expiry) || expiry <= Date.now()) throw new Error("Premium subscription has expired.");
  const tokenHash = await sha256Hex(token);
  const ledgerPath = `playSubscriptionTokens/${tokenHash}`;
  const { wallet } = await transactWallet(env, accessToken, uid, async wallet => {
    const existing = await firestoreGet(env, accessToken, ledgerPath);
    if (existing) {
      const old = decodeFields(existing);
      if (old.ownerUid !== uid) throw new Error("This subscription token belongs to another account.");
    }
    wallet.premiumExpiryMs = Math.max(wallet.premiumExpiryMs, expiry);
    return { writes: [{
      update: {
        name: firestoreResourceName(env, ledgerPath),
        fields: firestoreFields({ ownerUid: uid, productId: PREMIUM_PRODUCT_ID, tokenHash, purchaseToken: token, expiryMs: expiry, updatedAt: Date.now() })
      }
    }] };
  });
  return json({ ok: true, premiumActive: true, premiumExpiryMs: expiry, wallet: walletView(wallet) });
}

async function handleJudge(request, env, accessToken, uid, body) {
  // Android Capacitor plugin sends imageData + prompt. Keep image/theme aliases
  // for backward compatibility with older clients and test callers.
  const imageValue = body?.imageData ?? body?.image ?? "";
  const image = typeof imageValue === "string" ? imageValue.trim() : "";
  const clientPromptValue = body?.prompt;
  const clientPrompt = typeof clientPromptValue === "string" ? clientPromptValue.trim() : "";
  const theme = String(body?.theme || "Everyday Makeup").slice(0, 200);
  if (!/^data:image\/(png|jpeg|jpg|webp);base64,/i.test(image)) {
    return json({ error: "A valid makeup image is required. Expected imageData as a base64 data URL." }, 400);
  }
  if (image.length > 8000000) return json({ error: "Makeup image is too large." }, 413);
  if (clientPrompt.length > 6000) return json({ error: "Judging prompt is too long." }, 400);
  const reservation = await reserveEvaluationCredit(env, accessToken, uid);
  try {
    if (!env.OPENAI_API_KEY) throw new Error("OPENAI_API_KEY secret is missing.");
    const prompt = `${clientPrompt ? `APP-PROVIDED CLIENT AND CHALLENGE BRIEF:\n${clientPrompt}\n\n` : `Theme: ${theme}\n\n`}You are a strict professional makeup judge for Cheekbone Studio.

Evaluate ONLY makeup visibly applied by the user. Do not reward natural facial beauty, skin quality, facial symmetry, attractiveness, lighting, filters, hairstyle, or the model's natural features.

Scoring maxima: completion 25, theme 20, blending 20, symmetry 15, harmony 10, polish 10. Return integer scores only.

Strict evidence rules:
- If no clearly visible user-applied makeup is present, set makeupDetected=false and set every score to 0.
- Bare natural skin, naturally red lips, naturally dark eyebrows, naturally long eyelashes, facial artwork, and lighting are NOT makeup.
- If only one small makeup area is visible, completion must be very low.
- Do not assume makeup exists because the theme requests it.
- Score only what is clearly visible in the supplied image.
- Compare visible colors, style, placement and finish with the supplied challenge/theme brief.
- Do not invent makeup products or techniques that cannot be seen.
- Feedback must contain three concise, specific observations grounded in the image, including at least one improvement suggestion.
- Return only the required JSON object.`;

    const response = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.OPENAI_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "gpt-4.1-mini",
        input: [{
          role: "user",
          content: [
            { type: "input_text", text: prompt },
            { type: "input_image", image_url: image, detail: "high" }
          ]
        }],
        text: {
          format: {
            type: "json_schema",
            name: "makeup_judgement",
            strict: true,
            schema: SCHEMA
          }
        }
      })
    });

    const data = await response.json();
    if (!response.ok) throw new Error(data.error?.message || "OpenAI evaluation failed.");
    const outputText = (data.output || [])
      .flatMap(item => item.content || [])
      .find(item => item.type === "output_text")?.text;
    if (!outputText) throw new Error("OpenAI returned an empty evaluation.");
    const scores = JSON.parse(outputText);

    for (const key of Object.keys(LIMITS)) {
      const value = Number(scores[key]);
      if (!Number.isInteger(value) || value < 0 || value > LIMITS[key]) throw new Error(`Invalid score for ${key}.`);
      scores[key] = value;
    }
    if (!scores.makeupDetected) {
      for (const key of Object.keys(LIMITS)) scores[key] = 0;
    }
    if (!Array.isArray(scores.feedback) || scores.feedback.length < 1 || scores.feedback.some(x => typeof x !== "string")) throw new Error("Invalid feedback.");
    const total = Object.keys(LIMITS).reduce((sum, key) => sum + scores[key], 0);
    return json({ resultText: JSON.stringify({ ...scores, total }) });
  } catch (error) {
    try { await refundEvaluationCredit(env, accessToken, uid, reservation.source); }
    catch (refundError) { console.error("AI Judge token refund failed:", refundError); }
    return json({ error: error.message || "Evaluation failed. Token refund was attempted." }, 502);
  }
}


function accountDeletionPage(env) {
  const projectId = String(env.FIREBASE_PROJECT_ID || "cheekbone-studio");
  const config = {
    apiKey: String(env.FIREBASE_WEB_API_KEY || ""),
    authDomain: `${projectId}.firebaseapp.com`,
    projectId,
    appId: String(env.FIREBASE_WEB_APP_ID || "")
  };
  const appCheckSiteKey = String(env.FIREBASE_APPCHECK_SITE_KEY || "");
  const ready = Boolean(config.apiKey && config.appId && appCheckSiteKey);
  const configJson = JSON.stringify(config).replace(/</g, "\\u003c");
  const siteKeyJson = JSON.stringify(appCheckSiteKey).replace(/</g, "\\u003c");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Cheekbone Studio — Delete Account</title>
<style>
:root{color-scheme:light;--ink:#30232a;--muted:#756873;--line:#eadfe5;--pink:#a83e70;--soft:#fff5f9}*{box-sizing:border-box}body{margin:0;background:#fff8fb;color:var(--ink);font:16px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}.wrap{max-width:680px;margin:36px auto;padding:0 18px}.panel{background:white;border:1px solid var(--line);border-radius:20px;padding:28px;box-shadow:0 12px 36px #54233a0d}h1{font-size:27px;line-height:1.2;margin:0 0 10px}.sub{color:var(--muted);margin:0 0 22px}.notice{background:var(--soft);border:1px solid #f1dce6;border-radius:12px;padding:14px;margin:18px 0}.notice strong{display:block;margin-bottom:4px}ul{padding-left:22px}li{margin:7px 0}.btn{border:0;border-radius:11px;padding:13px 18px;font-weight:650;font-size:15px;cursor:pointer;width:100%;margin-top:12px}.primary{background:var(--pink);color:white}.danger{background:#9d263b;color:white}.secondary{background:#f3edf1;color:var(--ink)}.btn:disabled{opacity:.5;cursor:not-allowed}.status{margin-top:14px;min-height:24px;color:var(--muted);overflow-wrap:anywhere}.email{font-weight:650;overflow-wrap:anywhere}.hidden{display:none}.small{font-size:13px;color:var(--muted)}footer{margin:18px 4px;color:var(--muted);font-size:12px;text-align:center}button:focus-visible{outline:3px solid #e4a6c4;outline-offset:2px}
</style></head><body><main class="wrap"><section class="panel"><h1>Delete your Cheekbone Studio account</h1><p class="sub">You can request account deletion here even if the app is no longer installed on your device.</p>
<div class="notice"><strong>What will be deleted</strong><ul><li>Your Firebase sign-in account and account profile.</li><li>Your AI Judge wallet and unused token balance.</li><li>Makeup looks you shared publicly in Community Hub.</li><li>Your Premium access will end and an active subscription's auto-renewal cancellation will be requested.</li></ul></div>
<p><strong>Before you continue:</strong> deleting your account does not automatically refund previous payments or transfer unused tokens. The same email address will be restricted from creating another account for 90 days.</p>
<div id="setupWarning" class="notice ${ready?'hidden':''}"><strong>Deletion page setup is not finished</strong><span>This page needs the Firebase Web App ID and reCAPTCHA Enterprise App Check key to be configured by the developer. Account deletion is not available through this page yet.</span></div>
<div id="signedOut" class="${ready?'':'hidden'}"><p>Sign in with the Google account used for Cheekbone Studio. This verifies that you own the account being deleted.</p><button id="signIn" class="btn primary" ${ready?'':'disabled'}>Continue with Google</button></div>
<div id="signedIn" class="hidden"><p>Signed in as <span id="userEmail" class="email"></span></p><p class="small">Make sure this is the correct Cheekbone Studio account.</p><button id="deleteAccount" class="btn danger">Permanently delete my account</button><button id="signOut" class="btn secondary">Sign out</button></div>
<p id="status" class="status" role="status" aria-live="polite"></p>
</section><footer>Cheekbone Studio account deletion · Securely verified with Google and Firebase</footer></main>
<script type="module">
import { initializeApp } from 'https://www.gstatic.com/firebasejs/11.10.0/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  setPersistence,
  browserLocalPersistence
} from 'https://www.gstatic.com/firebasejs/11.10.0/firebase-auth.js';
import {
  initializeAppCheck,
  ReCaptchaEnterpriseProvider,
  getToken
} from 'https://www.gstatic.com/firebasejs/11.10.0/firebase-app-check.js';

const firebaseConfig = ${configJson};
const recaptchaSiteKey = ${siteKeyJson};
const ready = ${ready?'true':'false'};

const $ = id => document.getElementById(id);
const status = message => {
  $('status').textContent = message;
};

if (ready) {
  try {
    const app = initializeApp(firebaseConfig);
    const appCheck = initializeAppCheck(app, {
      provider: new ReCaptchaEnterpriseProvider(recaptchaSiteKey),
      isTokenAutoRefreshEnabled: true
    });

    const auth = getAuth(app);
    const provider = new GoogleAuthProvider();

    provider.setCustomParameters({
      prompt: 'select_account'
    });

    let authReady = false;

    const renderAuthState = user => {
      $('signedOut').classList.toggle('hidden', !!user);
      $('signedIn').classList.toggle('hidden', !user);

      if (user) {
        $('userEmail').textContent = user.email || 'Google account';
        status('Google sign-in successful. Check that this is the Cheekbone Studio account.');
      } else if (authReady) {
        status('V109: Not signed in. Please use Continue with Google to open the sign-in popup.');
      }
    };

    onAuthStateChanged(
      auth,
      user => {
        authReady = true;
        renderAuthState(user);
      },
      error => {
        status('Firebase authentication state error: ' +
          (error.code || '') + ' ' + (error.message || 'Please reload this page.'));
      }
    );

    status('V109: Google sign-in popup is ready.');

    await setPersistence(auth, browserLocalPersistence);

    if (auth.currentUser) {
      renderAuthState(auth.currentUser);
    }

    $('signIn').addEventListener('click', async () => {
      status('Opening Google sign-in window…');
      $('signIn').disabled = true;

      try {
        await setPersistence(auth, browserLocalPersistence);
        const credential = await signInWithPopup(auth, provider);
        renderAuthState(credential.user);
      } catch (error) {
        const code = error.code || 'unknown';
        const message = error.message || 'Please try again.';
        status('Google sign-in failed (' + code + '): ' + message);
      } finally {
        $('signIn').disabled = false;
      }
    });

    $('signOut').addEventListener('click', async () => {
      try {
        await signOut(auth);
        status('You have been signed out.');
      } catch (error) {
        status('Sign-out failed: ' + (error.message || 'Please try again.'));
      }
    });

    $('deleteAccount').addEventListener('click', async () => {
      const user = auth.currentUser;

      if (!user) {
        status('Please sign in again.');
        return;
      }

      if (!confirm(
        'Permanently delete the Cheekbone Studio account for ' +
        (user.email || 'this Google account') + '? This cannot be undone.'
      )) return;

      if (!confirm(
        'Final confirmation: delete the account, wallet, unused tokens and public shared looks, and request Premium auto-renewal cancellation?'
      )) return;

      const button = $('deleteAccount');
      button.disabled = true;
      status('Verifying your session and processing deletion. Please do not close this page…');

      try {
        const [idToken, appCheckResult] = await Promise.all([
          user.getIdToken(true),
          getToken(appCheck)
        ]);

        const response = await fetch('/account/delete', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer ' + idToken,
            'X-Firebase-AppCheck': appCheckResult.token
          },
          body: JSON.stringify({
            confirmation: 'DELETE_MY_ACCOUNT'
          })
        });

        const result = await response.json().catch(() => ({}));

        if (!response.ok) {
          throw new Error(result.error || 'The deletion request could not be completed.');
        }

        $('signedIn').classList.add('hidden');
        $('signedOut').classList.add('hidden');

        status('Your account deletion was completed. Your email address is restricted from re-registration for 90 days. You may now close this page.');

      } catch (error) {
        button.disabled = false;
        status('Deletion was not completed: ' +
          (error.message || 'Please contact support.'));
      }
    });

  } catch (error) {
    status('The secure deletion page could not start: ' +
      (error.message || 'Please contact support.'));
  }
}
</script></body></html>`;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders() });
    const requestPath = new URL(request.url).pathname.replace(/\/$/, "") || "/";
    if (request.method === "GET" && requestPath === "/account-deletion") {
      return new Response(accountDeletionPage(env), { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin" } });
    }
    if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);
    let body;
    try { body = await request.json(); }
    catch { return json({ error: "Invalid JSON." }, 400); }
    try {
      const uid = await authenticateFirebase(request, env);
      const accessToken = await getGoogleAccessToken(env);
      await verifyFirebaseAppCheck(request, env, accessToken);
      const path = new URL(request.url).pathname.replace(/\/$/, "") || "/";
      if (path === "/account/delete") return await handleAccountDeletion(request, env, accessToken, uid, body);
      if (path === "/account/check-email") return await handleEmailRestrictionCheck(request, env, accessToken);
      if (path === "/wallet") return json(await walletResponse(env, accessToken, uid));
      if (path === "/purchase/verify") return await handleTokenPurchase(env, accessToken, uid, body);
      if (path === "/subscription/verify") return await handlePremiumVerification(env, accessToken, uid, body);
      if (path === "/judge" || path === "/") return await handleJudge(request, env, accessToken, uid, body);
      return json({ error: "Not found." }, 404);
    } catch (error) {
      const message = error?.message || "Request failed.";
      const status = /Authentication required|Firebase authentication failed|App Check token is required|App Check verification failed/.test(message) ? 401 : /No AI Judge evaluations remaining/.test(message) ? 402 : 500;
      return json({ error: message }, status);
    }
  }
};
