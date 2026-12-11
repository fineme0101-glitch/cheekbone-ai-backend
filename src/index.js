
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
    completion: { type: "integer" },
    theme: { type: "integer" },
    blending: { type: "integer" },
    symmetry: { type: "integer" },
    harmony: { type: "integer" },
    polish: { type: "integer" },
    feedback: { type: "array", items: { type: "string" } }
  },
  required: [
    "completion", "theme", "blending",
    "symmetry", "harmony", "polish", "feedback"
  ]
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
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-Firebase-AppCheck",
    "Cache-Control": "no-store"
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders(),
      "Content-Type": "application/json"
    }
  });
}

function malaysiaMonthKey() {
  const d = new Date(Date.now() + 8 * 60 * 60 * 1000);
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
}

function b64url(input) {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : new Uint8Array(input);

  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function pemToArrayBuffer(pem) {
  const body = pem.replace(
    /-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,
    ""
  );

  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes.buffer;
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return [...new Uint8Array(digest)]
    .map(x => x.toString(16).padStart(2, "0"))
    .join("");
}

async function getServiceAccount(env) {
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON secret is missing.");
  }

  return JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
}

async function getGoogleAccessToken(env) {
  const account = await getServiceAccount(env);
  const now = Math.floor(Date.now() / 1000);

  const header = b64url(JSON.stringify({
    alg: "RS256",
    typ: "JWT"
  }));

  const claims = b64url(JSON.stringify({
    iss: account.client_email,
    scope:
      "https://www.googleapis.com/auth/androidpublisher " +
      "https://www.googleapis.com/auth/datastore " +
      "https://www.googleapis.com/auth/firebase",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));

  const unsigned = `${header}.${claims}`;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(account.private_key),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(unsigned)
  );

  const assertion = `${unsigned}.${b64url(signature)}`;

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type:
          "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion
      })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error(
      data.error_description ||
      "Google service authorization failed."
    );
  }

  return data.access_token;
}

async function authenticateFirebase(request, env) {
  const authorization =
    request.headers.get("Authorization") || "";

  const idToken = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";

  if (!idToken) {
    throw new Error("Authentication required.");
  }

  if (!env.FIREBASE_WEB_API_KEY) {
    throw new Error("FIREBASE_WEB_API_KEY secret is missing.");
  }

  const response = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ idToken })
    }
  );

  const data = await response.json();
  const uid = data?.users?.[0]?.localId;

  if (!response.ok || !uid) {
    throw new Error("Firebase authentication failed.");
  }

  return uid;
}

/*
 * UPDATED APP CHECK VERIFICATION
 * Returns Google's actual error message for diagnosis.
 */
async function verifyFirebaseAppCheck(request, env, accessToken) {
  const appCheckToken =
    request.headers.get("X-Firebase-AppCheck") || "";

  if (!appCheckToken) {
    throw new Error("Firebase App Check token is required.");
  }

  if (!env.FIREBASE_PROJECT_ID) {
    throw new Error("FIREBASE_PROJECT_ID is missing.");
  }

  const url =
    `https://firebaseappcheck.googleapis.com/v1beta/projects/${encodeURIComponent(env.FIREBASE_PROJECT_ID)}:verifyAppCheckToken`;

  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      appCheckToken
    })
  });

  const responseText = await response.text();

  let data = {};

  try {
    data = responseText ? JSON.parse(responseText) : {};
  } catch {
    data = {};
  }

  if (!response.ok) {
    const googleMessage =
      data?.error?.message ||
      responseText.slice(0, 1000) ||
      "No error details returned.";

    console.error(
      "Firebase App Check verification rejected:",
      {
        status: response.status,
        message: googleMessage
      }
    );

    throw new Error(
      `Firebase App Check verification failed (Google HTTP ${response.status}): ${googleMessage}`
    );
  }

  return data;
}

function firestoreBase(env) {
  if (!env.FIREBASE_PROJECT_ID) {
    throw new Error("FIREBASE_PROJECT_ID is missing.");
  }

  return `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
}

async function firestoreGet(env, accessToken, path, transaction) {
  const url =
    `${firestoreBase(env)}/${path}` +
    (transaction
      ? `?transaction=${encodeURIComponent(transaction)}`
      : "");

  const response = await fetch(url, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });

  if (response.status === 404) {
    return null;
  }

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      data.error?.message || "Firestore read failed."
    );
  }

  return data;
}

function fieldValue(value) {
  if (typeof value === "string") {
    return { stringValue: value };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (Number.isInteger(value)) {
    return { integerValue: String(value) };
  }

  if (typeof value === "number") {
    return { doubleValue: value };
  }

  return { nullValue: null };
}

function firestoreFields(object) {
  return Object.fromEntries(
    Object.entries(object).map(
      ([key, value]) => [key, fieldValue(value)]
    )
  );
}

function decodeFields(document) {
  const fields = document?.fields || {};
  const out = {};

  for (const [key, value] of Object.entries(fields)) {
    if (value.integerValue !== undefined) {
      out[key] = Number(value.integerValue);
    } else if (value.doubleValue !== undefined) {
      out[key] = Number(value.doubleValue);
    } else if (value.stringValue !== undefined) {
      out[key] = value.stringValue;
    } else if (value.booleanValue !== undefined) {
      out[key] = value.booleanValue;
    } else if (value.timestampValue !== undefined) {
      out[key] = value.timestampValue;
    } else {
      out[key] = null;
    }
  }

  return out;
}

async function firestoreBegin(env, accessToken) {
  const response = await fetch(
    `${firestoreBase(env)}:beginTransaction`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        options: { readWrite: {} }
      })
    }
  );

  const data = await response.json();

  if (!response.ok || !data.transaction) {
    throw new Error(
      data.error?.message ||
      "Could not start Firestore transaction."
    );
  }

  return data.transaction;
}

async function firestoreCommit(
  env,
  accessToken,
  transaction,
  writes
) {
  const response = await fetch(
    `${firestoreBase(env)}:commit`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        transaction,
        writes
      })
    }
  );

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      data.error?.message ||
      "Firestore transaction failed."
    );
  }

  return data;
}

function documentName(env, path) {
  return `${firestoreBase(env)}/${path}`;
}

async function transactWallet(
  env,
  accessToken,
  uid,
  mutator,
  extraReads = []
) {
  const walletPath = `users/${uid}/tokenWallet/main`;

  for (let attempt = 0; attempt < 3; attempt++) {
    const transaction =
      await firestoreBegin(env, accessToken);

    try {
      const [walletDoc, ...otherDocs] = await Promise.all([
        firestoreGet(
          env,
          accessToken,
          walletPath,
          transaction
        ),
        ...extraReads.map(path =>
          firestoreGet(env, accessToken, path, transaction)
        )
      ]);

      const current = walletDoc
        ? decodeFields(walletDoc)
        : {};

      const wallet = {
        extraTokens: Number(current.extraTokens || 0),
        monthKey: current.monthKey || malaysiaMonthKey(),
        freeMonthlyUsed: Number(current.freeMonthlyUsed || 0),
        premiumMonthlyUsed: Number(current.premiumMonthlyUsed || 0),
        premiumExpiryMs: Number(current.premiumExpiryMs || 0),
        updatedAt: Date.now()
      };

      const result = await mutator(wallet, otherDocs);

      if (result?.noWrite) {
        return { wallet, result };
      }

      const walletFields = firestoreFields(wallet);

      const writes = [
        {
          update: {
            name: documentName(env, walletPath),
            fields: walletFields
          },
          updateMask: {
            fieldPaths: Object.keys(walletFields)
          }
        },
        ...(result?.writes || [])
      ];

      await firestoreCommit(
        env,
        accessToken,
        transaction,
        writes
      );

      return { wallet, result };

    } catch (error) {
      if (attempt === 2) {
        throw error;
      }
    }
  }

  throw new Error(
    "Wallet transaction could not be completed."
  );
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
  const doc = await firestoreGet(
    env,
    accessToken,
    `users/${uid}/tokenWallet/main`
  );

  const wallet = doc ? decodeFields(doc) : {};

  const premium =
    Number(wallet.premiumExpiryMs || 0) > Date.now();

  const monthKey = malaysiaMonthKey();
  const sameMonth = wallet.monthKey === monthKey;

  const used = premium
    ? Number(sameMonth ? wallet.premiumMonthlyUsed || 0 : 0)
    : Number(sameMonth ? wallet.freeMonthlyUsed || 0 : 0);

  return {
    extraTokens: Number(wallet.extraTokens || 0),
    isPremium: premium,
    monthlyEvaluationsRemaining: Math.max(
      0,
      (premium
        ? PREMIUM_MONTHLY_LIMIT
        : FREE_MONTHLY_LIMIT) - used
    ),
    monthKey
  };
}

async function verifyPlayProduct(
  env,
  accessToken,
  productId,
  purchaseToken
) {
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;

  if (!packageName) {
    throw new Error("GOOGLE_PLAY_PACKAGE_NAME is missing.");
  }

  const url =
    `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/products/${encodeURIComponent(productId)}/tokens/${encodeURIComponent(purchaseToken)}`;

  const response = await fetch(url, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      data.error?.message ||
      "Google Play could not verify this purchase."
    );
  }

  if (data.productId !== productId) {
    throw new Error(
      "Google Play product ID does not match the requested item."
    );
  }

  if (Number(data.purchaseState) !== 0) {
    throw new Error(
      "Google Play has not marked this purchase as completed."
    );
  }

  if (Number(data.quantity || 1) !== 1) {
    throw new Error(
      "Unexpected purchase quantity. Please contact support."
    );
  }

  return data;
}

async function consumePlayProduct(
  env,
  accessToken,
  productId,
  purchaseToken
) {
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;

  const url =
    `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/products/${encodeURIComponent(productId)}/tokens/${encodeURIComponent(purchaseToken)}:consume`;

  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });

  if (!response.ok) {
    const data = await response.json().catch(() => ({}));

    throw new Error(
      data.error?.message ||
      "Google Play token consumption is pending."
    );
  }
}

async function verifyPremiumSubscription(
  env,
  accessToken,
  purchaseToken
) {
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;

  const url =
    `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/subscriptionsv2/tokens/${encodeURIComponent(purchaseToken)}`;

  const response = await fetch(url, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      data.error?.message ||
      "Google Play could not verify Premium."
    );
  }

  const allowedStates = new Set([
    "SUBSCRIPTION_STATE_ACTIVE",
    "SUBSCRIPTION_STATE_CANCELED",
    "SUBSCRIPTION_STATE_IN_GRACE_PERIOD"
  ]);

  if (!allowedStates.has(data.subscriptionState)) {
    throw new Error(
      "Premium subscription is not in an entitled state."
    );
  }

  const item = (data.lineItems || []).find(
    x => x.productId === PREMIUM_PRODUCT_ID
  );

  if (!item || !item.expiryTime) {
    throw new Error(
      "Premium subscription product or expiry was not found."
    );
  }

  if (
    item.offerDetails?.basePlanId &&
    item.offerDetails.basePlanId !== PREMIUM_BASE_PLAN_ID
  ) {
    throw new Error(
      "Unexpected Premium base plan."
    );
  }

  const expiry = Date.parse(item.expiryTime);

  if (!Number.isFinite(expiry) || expiry <= Date.now()) {
    throw new Error(
      "Premium subscription is not currently active."
    );
  }

  return expiry;
}

async function handleTokenPurchase(
  env,
  accessToken,
  uid,
  body
) {
  if (
    body.productId !== EXTRA_PRODUCT_ID ||
    typeof body.purchaseToken !== "string" ||
    body.purchaseToken.length < 20
  ) {
    return json({
      error: "Invalid token purchase details."
    }, 400);
  }

  await verifyPlayProduct(
    env,
    accessToken,
    EXTRA_PRODUCT_ID,
    body.purchaseToken
  );

  const hash = await sha256Hex(body.purchaseToken);
  const ledgerPath = `playPurchaseTokens/${hash}`;

  let alreadyProcessed = false;

  const { wallet } = await transactWallet(
    env,
    accessToken,
    uid,
    async (current, [ledger]) => {
      if (ledger) {
        const previous = decodeFields(ledger);

        if (
          previous.ownerUid !== uid ||
          previous.productId !== EXTRA_PRODUCT_ID
        ) {
          throw new Error(
            "This Google Play purchase is already linked to another account."
          );
        }

        alreadyProcessed = true;

        return { noWrite: true };
      }

      current.extraTokens += EXTRA_TOKEN_PACK_SIZE;

      return {
        writes: [{
          update: {
            name: documentName(env, ledgerPath),
            fields: firestoreFields({
              ownerUid: uid,
              productId: EXTRA_PRODUCT_ID,
              tokenHash: hash,
              orderId: String(body.orderId || ""),
              quantity: EXTRA_TOKEN_PACK_SIZE,
              createdAt: new Date().toISOString()
            })
          },
          currentDocument: { exists: false }
        }]
      };
    },
    [ledgerPath]
  );

  let consumePending = false;

  try {
    await consumePlayProduct(
      env,
      accessToken,
      EXTRA_PRODUCT_ID,
      body.purchaseToken
    );
  } catch (error) {
    consumePending = true;
  }

  return json({
    ok: true,
    alreadyProcessed,
    extraTokens: wallet.extraTokens,
    consumePending
  });
}

async function acknowledgePremiumSubscription(
  env,
  accessToken,
  purchaseToken
) {
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME;

  const url =
    `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${encodeURIComponent(packageName)}/purchases/subscriptions/${encodeURIComponent(PREMIUM_PRODUCT_ID)}/tokens/${encodeURIComponent(purchaseToken)}:acknowledge`;

  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({})
  });

  if (!response.ok) {
    const data = await response.json().catch(() => ({}));

    if (
      !/already acknowledged|already been acknowledged/i.test(
        data.error?.message || ""
      )
    ) {
      throw new Error(
        data.error?.message ||
        "Google Play Premium acknowledgement is pending."
      );
    }
  }
}

async function handlePremiumVerification(
  env,
  accessToken,
  uid,
  body
) {
  if (
    typeof body.purchaseToken !== "string" ||
    body.purchaseToken.length < 20
  ) {
    return json({
      error: "Missing Premium purchase token."
    }, 400);
  }

  const expiry = await verifyPremiumSubscription(
    env,
    accessToken,
    body.purchaseToken
  );

  const hash = await sha256Hex(body.purchaseToken);
  const ledgerPath = `playSubscriptionTokens/${hash}`;

  const { wallet } = await transactWallet(
    env,
    accessToken,
    uid,
    async (current, [ledger]) => {
      if (ledger) {
        const previous = decodeFields(ledger);

        if (
          previous.ownerUid !== uid ||
          previous.productId !== PREMIUM_PRODUCT_ID
        ) {
          throw new Error(
            "This Premium purchase is already linked to another account."
          );
        }
      }

      current.premiumExpiryMs = Math.max(
        current.premiumExpiryMs,
        expiry
      );

      return ledger
        ? {}
        : {
            writes: [{
              update: {
                name: documentName(env, ledgerPath),
                fields: firestoreFields({
                  ownerUid: uid,
                  productId: PREMIUM_PRODUCT_ID,
                  tokenHash: hash,
                  createdAt: new Date().toISOString()
                })
              },
              currentDocument: { exists: false }
            }]
          };
    },
    [ledgerPath]
  );

  await acknowledgePremiumSubscription(
    env,
    accessToken,
    body.purchaseToken
  );

  return json({
    ok: true,
    isPremium: true,
    premiumExpiryMs: wallet.premiumExpiryMs
  });
}

async function reserveEvaluationCredit(
  env,
  accessToken,
  uid
) {
  let source = null;

  await transactWallet(
    env,
    accessToken,
    uid,
    async current => {
      resetMonthly(current);

      const premium =
        current.premiumExpiryMs > Date.now();

      if (
        premium &&
        current.premiumMonthlyUsed < PREMIUM_MONTHLY_LIMIT
      ) {
        current.premiumMonthlyUsed += 1;
        source = "premium";

      } else if (
        !premium &&
        current.freeMonthlyUsed < FREE_MONTHLY_LIMIT
      ) {
        current.freeMonthlyUsed += 1;
        source = "free";

      } else if (current.extraTokens > 0) {
        current.extraTokens -= 1;
        source = "extra";

      } else {
        return {
          noWrite: true,
          denied: true
        };
      }

      return {};
    }
  );

  if (!source) {
    throw new Error(
      "No AI Judge evaluations remaining. Buy 3 extra tokens or check your Premium plan."
    );
  }

  return { source };
}

async function refundEvaluationCredit(
  env,
  accessToken,
  uid,
  source
) {
  await transactWallet(
    env,
    accessToken,
    uid,
    async current => {
      if (source === "premium") {
        current.premiumMonthlyUsed =
          Math.max(0, current.premiumMonthlyUsed - 1);

      } else if (source === "free") {
        current.freeMonthlyUsed =
          Math.max(0, current.freeMonthlyUsed - 1);

      } else if (source === "extra") {
        current.extraTokens += 1;
      }

      return {};
    }
  );
}

async function handleJudge(
  request,
  env,
  accessToken,
  uid,
  body
) {
  if (!env.OPENAI_API_KEY) {
    return json({
      error: "OPENAI_API_KEY is missing."
    }, 500);
  }

  const imageData = body?.imageData;
  const prompt = body?.prompt;

  if (
    typeof imageData !== "string" ||
    !/^data:image\/(png|jpeg|jpg|webp);base64,/i.test(imageData)
  ) {
    return json({
      error: "Invalid image data."
    }, 400);
  }

  if (imageData.length > 8000000) {
    return json({
      error: "Image too large."
    }, 413);
  }

  if (
    typeof prompt !== "string" ||
    prompt.length < 20 ||
    prompt.length > 6000
  ) {
    return json({
      error: "Invalid judging prompt."
    }, 400);
  }

  const reservation = await reserveEvaluationCredit(
    env,
    accessToken,
    uid
  );

  try {
    const response = await fetch(
      "https://api.openai.com/v1/responses",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.OPENAI_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          model: env.OPENAI_MODEL || "gpt-4.1-mini",
          store: false,
          input: [{
            role: "user",
            content: [
              {
                type: "input_text",
                text:
                  prompt +
                  "\nEvaluate visible makeup artistry only. " +
                  "Do not judge the person's identity, appearance, " +
                  "or facial attractiveness. Return scores according " +
                  "to the six categories. Be fair, consistent and specific."
              },
              {
                type: "input_image",
                image_url: imageData,
                detail: "high"
              }
            ]
          }],
          text: {
            format: {
              type: "json_schema",
              name: "cheekbone_judgement",
              strict: true,
              schema: SCHEMA
            }
          }
        })
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        data.error?.message || "OpenAI request failed."
      );
    }

    let resultText = "";

    for (const item of data.output || []) {
      if (item.type === "message") {
        for (const part of item.content || []) {
          if (part.type === "output_text") {
            resultText += part.text;
          }
        }
      }
    }

    if (!resultText) {
      throw new Error("No AI result returned.");
    }

    const scores = JSON.parse(resultText);

    for (const [key, max] of Object.entries(LIMITS)) {
      if (
        !Number.isInteger(scores[key]) ||
        scores[key] < 0 ||
        scores[key] > max
      ) {
        throw new Error(`Invalid score: ${key}`);
      }
    }

    if (
      !Array.isArray(scores.feedback) ||
      scores.feedback.length < 1 ||
      scores.feedback.some(x => typeof x !== "string")
    ) {
      throw new Error("Invalid feedback.");
    }

    const total = Object.keys(LIMITS).reduce(
      (sum, key) => sum + scores[key],
      0
    );

    return json({
      resultText: JSON.stringify({
        ...scores,
        total
      })
    });

  } catch (error) {
    try {
      await refundEvaluationCredit(
        env,
        accessToken,
        uid,
        reservation.source
      );
    } catch (refundError) {
      console.error(
        "AI Judge token refund failed:",
        refundError
      );
    }

    return json({
      error:
        error.message ||
        "Evaluation failed. Token refund was attempted."
    }, 502);
  }
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders()
      });
    }

    if (request.method !== "POST") {
      return json({
        error: "Method not allowed."
      }, 405);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({
        error: "Invalid JSON."
      }, 400);
    }

    try {
      const uid = await authenticateFirebase(request, env);

      const accessToken =
        await getGoogleAccessToken(env);

      await verifyFirebaseAppCheck(
        request,
        env,
        accessToken
      );

      const path =
        new URL(request.url).pathname.replace(/\/$/, "") || "/";

      if (path === "/wallet") {
        return json(
          await walletResponse(env, accessToken, uid)
        );
      }

      if (path === "/purchase/verify") {
        return await handleTokenPurchase(
          env,
          accessToken,
          uid,
          body
        );
      }

      if (path === "/subscription/verify") {
        return await handlePremiumVerification(
          env,
          accessToken,
          uid,
          body
        );
      }

      if (path === "/judge" || path === "/") {
        return await handleJudge(
          request,
          env,
          accessToken,
          uid,
          body
        );
      }

      return json({
        error: "Not found."
      }, 404);

    } catch (error) {
      const message =
        error?.message || "Request failed.";

      console.error("Worker request failed:", message);

      const status =
        /Authentication required|Firebase authentication failed|App Check token is required|App Check verification failed/.test(message)
          ? 401
          : /No AI Judge evaluations remaining/.test(message)
            ? 402
            : 500;

      return json({
        error: message
      }, status);
    }
  }
};
