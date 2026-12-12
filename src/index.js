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
    // Web Crypto returns ArrayBuffer for crypto.subtle.sign/digest.
    bytes = new Uint8Array(input);
  } else if (ArrayBuffer.isView(input)) {
    // Also support Uint8Array, DataView and other typed-array views.
    bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  } else if (Array.isArray(input)) {
    bytes = Uint8Array.from(input);
  } else {
    throw new TypeError("b64url expects a string, ArrayBuffer, typed-array view, or byte array.");
  }

  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }

  return btoa(binary)
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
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


async function isGoogleProviderAccount(request, env) {
  const idToken = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/, "");
  if (!idToken || !env.FIREBASE_WEB_API_KEY) return false;
  const response = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idToken })
  });
  const data = await response.json();
  const user = data?.users?.[0];
  if (!response.ok || !user?.localId) return false;
  return Array.isArray(user.providerUserInfo) &&
    user.providerUserInfo.some(provider => provider?.providerId === "google.com");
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
        update: { name: documentName(env, walletPath), fields: walletFields },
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
}

async function walletResponse(env, accessToken, uid) {
  const doc = await firestoreGet(env, accessToken, `users/${uid}/tokenWallet/main`);
  const wallet = doc ? decodeFields(doc) : {};
  const premium = Number(wallet.premiumExpiryMs || 0) > Date.now();
  const monthKey = malaysiaMonthKey();
  const sameMonth = wallet.monthKey === monthKey;
  const used = premium ? Number(sameMonth ? wallet.premiumMonthlyUsed || 0 : 0) : Number(sameMonth ? wallet.freeMonthlyUsed || 0 : 0);
  return {
    extraTokens: Number(wallet.extraTokens || 0),
    isPremium: premium,
    monthlyEvaluationsRemaining: Math.max(0, (premium ? PREMIUM_MONTHLY_LIMIT : FREE_MONTHLY_LIMIT) - used),
    monthKey
  };
}

async function verifyPlayProduct(env, accessToken, productId, purchaseToken) {
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;
  if (!packageName) throw new Error("GOOGLE_PLAY_PACKAGE_NAME is missing.");
  const url = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/products/${encodeURIComponent(productId)}/tokens/${encodeURIComponent(purchaseToken)}`;
  const response = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || "Google Play could not verify this purchase.");
  if (data.productId !== productId) throw new Error("Google Play product ID does not match the requested item.");
  if (Number(data.purchaseState) !== 0) throw new Error("Google Play has not marked this purchase as completed.");
  if (Number(data.quantity || 1) !== 1) throw new Error("Unexpected purchase quantity. Please contact support.");
  return data;
}

async function consumePlayProduct(env, accessToken, productId, purchaseToken) {
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;
  const url = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/products/${encodeURIComponent(productId)}/tokens/${encodeURIComponent(purchaseToken)}:consume`;
  const response = await fetch(url, { method: "POST", headers: { Authorization: `Bearer ${accessToken}` } });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.error?.message || "Google Play token consumption is pending.");
  }
}

async function verifyPremiumSubscription(env, accessToken, purchaseToken) {
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;
  const url = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/subscriptionsv2/tokens/${encodeURIComponent(purchaseToken)}`;
  const response = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || "Google Play could not verify Premium.");
  const allowedStates = new Set(["SUBSCRIPTION_STATE_ACTIVE", "SUBSCRIPTION_STATE_CANCELED", "SUBSCRIPTION_STATE_IN_GRACE_PERIOD"]);
  if (!allowedStates.has(data.subscriptionState)) throw new Error("Premium subscription is not in an entitled state.");
  const item = (data.lineItems || []).find(x => x.productId === PREMIUM_PRODUCT_ID);
  if (!item || !item.expiryTime) throw new Error("Premium subscription product or expiry was not found.");
  if (item.offerDetails?.basePlanId && item.offerDetails.basePlanId !== PREMIUM_BASE_PLAN_ID) {
    throw new Error("Unexpected Premium base plan.");
  }
  const expiry = Date.parse(item.expiryTime);
  if (!Number.isFinite(expiry) || expiry <= Date.now()) throw new Error("Premium subscription is not currently active.");
  return expiry;
}

async function handleTokenPurchase(env, accessToken, uid, body) {
  if (body.productId !== EXTRA_PRODUCT_ID || typeof body.purchaseToken !== "string" || body.purchaseToken.length < 20) {
    return json({ error: "Invalid token purchase details." }, 400);
  }
  await verifyPlayProduct(env, accessToken, EXTRA_PRODUCT_ID, body.purchaseToken);
  const hash = await sha256Hex(body.purchaseToken);
  const ledgerPath = `playPurchaseTokens/${hash}`;
  let alreadyProcessed = false;
  const { wallet } = await transactWallet(env, accessToken, uid, async (current, [ledger]) => {
    if (ledger) {
      const previous = decodeFields(ledger);
      if (previous.ownerUid !== uid || previous.productId !== EXTRA_PRODUCT_ID) throw new Error("This Google Play purchase is already linked to another account.");
      alreadyProcessed = true;
      return { noWrite: true };
    }
    current.extraTokens += EXTRA_TOKEN_PACK_SIZE;
    return {
      writes: [{
        update: {
          name: documentName(env, ledgerPath),
          fields: firestoreFields({ ownerUid: uid, productId: EXTRA_PRODUCT_ID, tokenHash: hash, orderId: String(body.orderId || ""), quantity: EXTRA_TOKEN_PACK_SIZE, createdAt: new Date().toISOString() })
        },
        currentDocument: { exists: false }
      }]
    };
  }, [ledgerPath]);
  // Consume only after the idempotent Firestore credit has committed.
  let consumePending = false;
  try { await consumePlayProduct(env, accessToken, EXTRA_PRODUCT_ID, body.purchaseToken); }
  catch (error) { consumePending = true; }
  return json({ ok: true, alreadyProcessed, extraTokens: wallet.extraTokens, consumePending });
}

async function acknowledgePremiumSubscription(env, accessToken, purchaseToken) {
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;
  const url = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/subscriptions/${encodeURIComponent(PREMIUM_PRODUCT_ID)}/tokens/${encodeURIComponent(purchaseToken)}:acknowledge`;
  const response = await fetch(url, { method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify({}) });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    // Already acknowledged is harmless; other failures must remain visible for retry.
    if (!/already acknowledged|already been acknowledged/i.test(data.error?.message || "")) {
      throw new Error(data.error?.message || "Google Play Premium acknowledgement is pending.");
    }
  }
}

async function handlePremiumVerification(env, accessToken, uid, body) {
  if (typeof body.purchaseToken !== "string" || body.purchaseToken.length < 20) return json({ error: "Missing Premium purchase token." }, 400);
  const expiry = await verifyPremiumSubscription(env, accessToken, body.purchaseToken);
  const hash = await sha256Hex(body.purchaseToken);
  const ledgerPath = `playSubscriptionTokens/${hash}`;
  const { wallet } = await transactWallet(env, accessToken, uid, async (current, [ledger]) => {
    if (ledger) {
      const previous = decodeFields(ledger);
      if (previous.ownerUid !== uid || previous.productId !== PREMIUM_PRODUCT_ID) throw new Error("This Premium purchase is already linked to another account.");
    }
    current.premiumExpiryMs = Math.max(current.premiumExpiryMs, expiry);
    return ledger ? {} : { writes: [{
      update: { name: documentName(env, ledgerPath), fields: firestoreFields({ ownerUid: uid, productId: PREMIUM_PRODUCT_ID, tokenHash: hash, purchaseToken: body.purchaseToken, createdAt: new Date().toISOString() }) },
      currentDocument: { exists: false }
    }] };
  }, [ledgerPath]);
  await acknowledgePremiumSubscription(env, accessToken, body.purchaseToken);
  return json({ ok: true, isPremium: true, premiumExpiryMs: wallet.premiumExpiryMs });
}

async function reserveEvaluationCredit(env, accessToken, uid) {
  let source = null;
  const { wallet } = await transactWallet(env, accessToken, uid, async current => {
    resetMonthly(current);
    const premium = current.premiumExpiryMs > Date.now();
    if (premium && current.premiumMonthlyUsed < PREMIUM_MONTHLY_LIMIT) {
      current.premiumMonthlyUsed += 1;
      source = "premium";
    } else if (!premium && current.freeMonthlyUsed < FREE_MONTHLY_LIMIT) {
      current.freeMonthlyUsed += 1;
      source = "free";
    } else if (current.extraTokens > 0) {
      current.extraTokens -= 1;
      source = "extra";
    } else {
      return { noWrite: true, denied: true };
    }
    return {};
  });
  if (!source) throw new Error("No AI Judge evaluations remaining. Buy 3 extra tokens or check your Premium plan.");
  return { source, wallet };
}

async function refundEvaluationCredit(env, accessToken, uid, source) {
  await transactWallet(env, accessToken, uid, async current => {
    if (source === "premium") current.premiumMonthlyUsed = Math.max(0, current.premiumMonthlyUsed - 1);
    else if (source === "free") current.freeMonthlyUsed = Math.max(0, current.freeMonthlyUsed - 1);
    else if (source === "extra") current.extraTokens += 1;
    return {};
  });
}

async function handleJudge(request, env, accessToken, uid, body) {
  if (!env.OPENAI_API_KEY) return json({ error: "OPENAI_API_KEY is missing." }, 500);
  const beforeImageData = body?.beforeImageData;
  const imageData = body?.imageData;
  const prompt = body?.prompt;

  const validImage = value => typeof value === "string" && /^data:image\/(png|jpeg|jpg|webp);base64,/i.test(value);
  if (!validImage(beforeImageData)) return json({ error: "Invalid BEFORE image data." }, 400);
  if (!validImage(imageData)) return json({ error: "Invalid AFTER image data." }, 400);
  if (beforeImageData.length > 8000000 || imageData.length > 8000000) return json({ error: "Before/after image too large." }, 413);
  if (typeof prompt !== "string" || prompt.length < 20 || prompt.length > 6000) return json({ error: "Invalid judging prompt." }, 400);

  const reservation = await reserveEvaluationCredit(env, accessToken, uid);
  try {
    const comparisonInstructions = [
      "You are an expert makeup judge for Cheekbone Studio. You are given TWO images of the exact same client portrait.",
      "IMAGE 1 is BEFORE: the original portrait with all user-applied makeup pigment layers deliberately removed.",
      "IMAGE 2 is AFTER: the same portrait with the user's applied makeup pigment layers rendered.",
      "MANDATORY EVIDENCE RULE: Compare IMAGE 2 directly against IMAGE 1. Award points ONLY for convincing, visible makeup changes added by the user between these images.",
      "Do not count anything already present in IMAGE 1: natural facial features, natural lip colour, brows, skin shading, face artwork, hair, lighting, or illustration details are not makeup application.",
      "If IMAGE 2 is identical or nearly identical to IMAGE 1, or if no convincing user-applied makeup pigment is visible in IMAGE 2 relative to IMAGE 1, set makeupDetected=false.",
      "If makeupDetected=false, scores MUST be completion 0-2, theme 0-2, blending 0-2, symmetry 0-2, harmony 0-1, polish 0-1 (maximum total 10). Feedback must explicitly say that no clear applied makeup was detected.",
      "If makeupDetected=true, evaluate only the visible differences introduced in IMAGE 2. Do not infer makeup from attractiveness, natural features, the BEFORE image, or the requested brief alone.",
      "THEME MATCH — 20 POINTS: Judge how successfully the complete AFTER makeup look communicates and interprets the requested theme, occasion, mood, atmosphere, character, and style. Consider the overall visual impression: the combination of complexion, eyes, cheeks, lips, finish, intensity, and colour relationships. Do NOT treat the requested colours or product descriptions as a rigid checklist. A creative alternative palette, lip colour, or eye style can earn a high Theme Match score when it visibly supports the theme and creates a coherent, convincing interpretation.",
      "The theme's overall aesthetic is the primary standard for Theme Match. Specific client preferences in the brief (for example winged eyeliner, classic red lips, or a particular glamour level) are secondary supporting requirements. Consider them moderately: a missing requested detail may reduce the score slightly when it meaningfully affects the brief, but it must NOT automatically make an otherwise excellent theme interpretation score poorly.",
      "Do not confuse literal colour compliance with theme suitability. For example, a rosy, pink, nude, berry, or other alternative lip colour may still suit an intimate evening or glamour theme if the overall look supports the mood. Likewise, a different eyeliner shape may still fit the requested style if the finished eye look communicates the intended aesthetic.",
      "COLOR HARMONY — 10 POINTS: Judge whether the colours actually visible in the AFTER makeup work together, complement the overall look, and suit the theme's mood and aesthetic. Reward intentional, balanced, cohesive colour choices, including creative alternatives to the exact colours named in the brief. Do NOT deduct heavily just because the user chose a different colour from the requested one. Deduct when the visible colours genuinely clash, look disconnected, or undermine the overall design.",
      "COMPLETION — 25 POINTS: Judge how fully and intentionally the visible makeup application develops the look. Consider the relevant facial areas and requested style, but do not require every optional detail if the overall design is complete and convincing. A few small marks must not receive a high completion score.",
      "BLENDING — 20 POINTS: Judge the visible smoothness, transitions, diffusion, and control of applied makeup pigment. Do not penalize a deliberate crisp edge (such as a clean eyeliner wing) merely because it is not blended.",
      "SYMMETRY & PLACEMENT — 15 POINTS: Judge the placement and balance of the applied makeup where symmetry is relevant to the design. Allow intentional asymmetry when it is clearly part of the style.",
      "OVERALL POLISH — 10 POINTS: Judge the finished look's refinement, consistency, intentionality, and presentation based only on the makeup changes visible in IMAGE 2.",
      "Score each category independently and proportionately to its maximum. Do not inflate scores automatically; the score must be supported by visible evidence. However, do not use one missed client preference to unfairly lower several different categories at once.",
      "FEEDBACK: Give specific, balanced feedback based on the visible AFTER result and the BEFORE/AFTER comparison. Mention genuine strengths first, including successful theme interpretation or creative colour choices. Then give practical improvements. If a requested detail was not followed, explain it as a small brief-compliance opportunity where appropriate; do not describe a theme-suitable alternative as a failure.",
      "Use the exact category maxima: completion 25, theme 20, blending 20, symmetry 15, harmony 10, polish 10. Return only the required JSON."
    ].join(" ");

    const response = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.OPENAI_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: env.OPENAI_MODEL || "gpt-4.1-mini",
        store: false,
        input: [{ role: "user", content: [
          { type: "input_text", text: comparisonInstructions + "\n\nCLIENT/THEME JUDGING BRIEF:\n" + prompt },
          { type: "input_text", text: "IMAGE 1 — BEFORE (original portrait, no user makeup):" },
          { type: "input_image", image_url: beforeImageData, detail: "high" },
          { type: "input_text", text: "IMAGE 2 — AFTER (portrait after user makeup application):" },
          { type: "input_image", image_url: imageData, detail: "high" }
        ] }],
        text: { format: { type: "json_schema", name: "cheekbone_judgement", strict: true, schema: SCHEMA } }
      })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error?.message || "OpenAI request failed.");
    let resultText = "";
    for (const item of data.output || []) {
      if (item.type === "message") for (const part of item.content || []) if (part.type === "output_text") resultText += part.text;
    }
    if (!resultText) throw new Error("No AI result returned.");
    const scores = JSON.parse(resultText);
    if (typeof scores.makeupDetected !== "boolean") throw new Error("Missing makeup evidence decision.");
    const scoreLimits = scores.makeupDetected ? LIMITS : { completion: 2, theme: 2, blending: 2, symmetry: 2, harmony: 1, polish: 1 };
    for (const [key, max] of Object.entries(scoreLimits)) {
      if (!Number.isInteger(scores[key]) || scores[key] < 0 || scores[key] > max) throw new Error(`Invalid score: ${key}`);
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
import { getAuth, GoogleAuthProvider, onAuthStateChanged, signInWithRedirect, getRedirectResult, signOut } from 'https://www.gstatic.com/firebasejs/11.10.0/firebase-auth.js';
import { initializeAppCheck, ReCaptchaEnterpriseProvider, getToken } from 'https://www.gstatic.com/firebasejs/11.10.0/firebase-app-check.js';
const firebaseConfig=${configJson};
const recaptchaSiteKey=${siteKeyJson};
const ready=${ready?'true':'false'};
const $=id=>document.getElementById(id);
const status=(message)=>{$('status').textContent=message;};
if(ready){
 try{
  const app=initializeApp(firebaseConfig);
  const appCheck=initializeAppCheck(app,{provider:new ReCaptchaEnterpriseProvider(recaptchaSiteKey),isTokenAutoRefreshEnabled:true});
  const auth=getAuth(app);
  const provider=new GoogleAuthProvider();
  provider.setCustomParameters({prompt:'select_account'});
  getRedirectResult(auth).catch(error=>status('Google sign-in failed: '+(error.message||'Please try again.')));
  onAuthStateChanged(auth,user=>{
   $('signedOut').classList.toggle('hidden',!!user);
   $('signedIn').classList.toggle('hidden',!user);
   if(user)$('userEmail').textContent=user.email||'Google account';
  });
  $('signIn').addEventListener('click',async()=>{status('Opening Google sign-in…');try{await signInWithRedirect(auth,provider);}catch(error){status('Could not start Google sign-in: '+(error.message||'Please try again.'));}});
  $('signOut').addEventListener('click',async()=>{await signOut(auth);status('You have been signed out.');});
  $('deleteAccount').addEventListener('click',async()=>{
   const user=auth.currentUser;if(!user){status('Please sign in again.');return;}
   if(!confirm('Permanently delete the Cheekbone Studio account for '+(user.email||'this Google account')+'? This cannot be undone.'))return;
   if(!confirm('Final confirmation: delete the account, wallet, unused tokens and public shared looks, and request Premium auto-renewal cancellation?'))return;
   const button=$('deleteAccount');button.disabled=true;status('Verifying your session and processing deletion. Please do not close this page…');
   try{
    const [idToken,appCheckResult]=await Promise.all([user.getIdToken(true),getToken(appCheck)]);
    const response=await fetch('/account/delete',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+idToken,'X-Firebase-AppCheck':appCheckResult.token},body:JSON.stringify({confirmation:'DELETE_MY_ACCOUNT'})});
    const result=await response.json().catch(()=>({}));
    if(!response.ok)throw new Error(result.error||'The deletion request could not be completed.');
    $('signedIn').classList.add('hidden');$('signedOut').classList.add('hidden');
    status('Your account deletion was completed. Your email address is restricted from re-registration for 90 days. You may now close this page.');
   }catch(error){button.disabled=false;status('Deletion was not completed: '+(error.message||'Please contact support. If Premium cancellation failed, the account was not deleted.'));}
  });
 }catch(error){status('The secure deletion page could not start: '+(error.message||'Please contact support.'));}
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
      const requiresGoogleLogin = ["/judge", "/", "/purchase/verify", "/subscription/verify"].includes(path);
      const googleSignedIn = await isGoogleProviderAccount(request, env);
      if (path === "/wallet" && !googleSignedIn) {
        return json({
          guest: true,
          extraTokens: 0,
          isPremium: false,
          monthlyEvaluationsRemaining: 0,
          monthKey: malaysiaMonthKey()
        });
      }
      if (requiresGoogleLogin && !googleSignedIn) {
        return json({ error: "Log masuk menggunakan akaun Google untuk menggunakan AI Judge atau membeli token." }, 403);
      }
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
