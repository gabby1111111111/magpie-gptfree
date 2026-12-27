import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  PROXY_ENV_KEYS,
  asProxyFailure,
  isProxyFailure,
  maskProxyUrl,
  redactProxySecrets,
  resolveProxy,
} from "../lib/proxy-config.mjs";
import { refreshCodexToken } from "../lib/web-oauth.mjs";
import { poolFetch, renewAccount, CODEX_BASE } from "../lib/codex-pool.mjs";

function jwt(delta, email = "a@example.com") {
  return [
    Buffer.from('{"alg":"RS256","typ":"JWT"}').toString("base64url"),
    Buffer.from(JSON.stringify({
      exp: Math.floor(Date.now() / 1000) + delta, email,
      "https://api.openai.com/auth": { chatgpt_account_id: "acct123" },
    })).toString("base64url"),
    "signature",
  ].join(".");
}

// Run fn with exactly the given proxy env (all other proxy keys cleared),
// restoring the previous environment afterwards.
async function withProxyEnv(pairs, fn) {
  const saved = {};
  for (const key of PROXY_ENV_KEYS) saved[key] = process.env[key];
  for (const key of PROXY_ENV_KEYS) delete process.env[key];
  for (const [key, value] of Object.entries(pairs)) {
    if (value !== undefined) process.env[key] = value;
  }
  try {
    return await fn();
  } finally {
    for (const key of PROXY_ENV_KEYS) delete process.env[key];
    for (const [key, value] of Object.entries(saved)) {
      if (value !== undefined) process.env[key] = value;
    }
  }
}

test("resolveProxy prefers explicit, then standard env, then MAGPIE_* env", async () => {
  await withProxyEnv({}, () => {
    assert.equal(resolveProxy(), "");
    assert.equal(resolveProxy("http://127.0.0.1:1111"), "http://127.0.0.1:1111");
  });
  await withProxyEnv({ MAGPIE_HTTPS_PROXY: "http://127.0.0.1:2260" }, () => {
    assert.equal(resolveProxy(), "http://127.0.0.1:2260");
  });
  await withProxyEnv({ MAGPIE_HTTP_PROXY: "http://127.0.0.1:2261" }, () => {
    assert.equal(resolveProxy(), "http://127.0.0.1:2261");
  });
  await withProxyEnv({
    HTTPS_PROXY: "http://127.0.0.1:7890",
    MAGPIE_HTTPS_PROXY: "http://127.0.0.1:2260",
  }, () => {
    // Standard name wins when both spellings exist.
    assert.equal(resolveProxy(), "http://127.0.0.1:7890");
    assert.equal(resolveProxy("http://127.0.0.1:1111"), "http://127.0.0.1:1111");
  });
  await withProxyEnv({ https_proxy: "http://127.0.0.1:7891" }, () => {
    assert.equal(resolveProxy(), "http://127.0.0.1:7891");
  });
});

test("maskProxyUrl masks credentials but keeps the host", () => {
  assert.equal(maskProxyUrl(""), "");
  assert.equal(maskProxyUrl("http://127.0.0.1:7890"), "http://127.0.0.1:7890");
  assert.equal(maskProxyUrl("http://user:secret@127.0.0.1:2260"), "http://user:***@127.0.0.1:2260/");
  assert.equal(maskProxyUrl("http://user@proxy.example.com:8080"), "http://***@proxy.example.com:8080/");
  assert.equal(maskProxyUrl("not a url"), "[invalid-proxy-url]");
});

test("redactProxySecrets never leaks the raw proxy URL or credentials", () => {
  const raw = "http://user:s3cret@127.0.0.1:2260";
  const text = `connect failed for ${raw} (user:s3cret@127.0.0.1:2260)`;
  const redacted = redactProxySecrets(text, raw);
  assert.equal(redacted.includes("s3cret"), false);
  assert.equal(redacted.includes(raw), false);
  assert.match(redacted, /127\.0\.0\.1:2260/);
  assert.equal(redactProxySecrets("nothing secret here", raw), "nothing secret here");
  assert.equal(redactProxySecrets(text, ""), text);
});

test("asProxyFailure tags the error and masks the proxy", () => {
  const err = asProxyFailure(new Error("connect ECONNREFUSED"), "http://user:s3cret@127.0.0.1:2260");
  assert.equal(isProxyFailure(err), true);
  assert.equal(err.code, "proxy_failure");
  assert.match(err.message, /代理/);
  assert.match(err.message, /127\.0\.0\.1:2260/);
  assert.equal(err.message.includes("s3cret"), false);
  assert.equal(err.proxyUrl.includes("s3cret"), false);
  assert.equal(isProxyFailure(new Error("boom")), false);
  assert.equal(isProxyFailure(null), false);
});

test("OAuth renewal through a dead proxy fails explicitly and never falls back to direct", async () => {
  const origFetch = globalThis.fetch;
  let directCalls = 0;
  globalThis.fetch = async () => {
    directCalls++;
    throw new Error("direct fetch must not happen when a proxy is configured");
  };
  try {
    await withProxyEnv({}, async () => {
      await assert.rejects(
        refreshCodexToken({ refreshToken: "dummy-refresh-token", proxy: "http://127.0.0.1:9" }),
        (err) => {
          assert.equal(err.code, "proxy_failure");
          assert.match(err.message, /代理/);
          assert.match(err.message, /127\.0\.0\.1:9/);
          return true;
        },
      );
    });
    assert.equal(directCalls, 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("OAuth renewal reads MAGPIE_HTTPS_PROXY when no standard proxy is set", async () => {
  const origFetch = globalThis.fetch;
  let directCalls = 0;
  globalThis.fetch = async () => {
    directCalls++;
    throw new Error("direct fetch must not happen when a proxy is configured");
  };
  try {
    await withProxyEnv({ MAGPIE_HTTPS_PROXY: "http://127.0.0.1:9" }, async () => {
      await assert.rejects(
        refreshCodexToken({ refreshToken: "dummy-refresh-token" }),
        (err) => {
          assert.equal(err.code, "proxy_failure");
          assert.match(err.message, /127\.0\.0\.1:9/);
          return true;
        },
      );
    });
    assert.equal(directCalls, 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("renewAccount rethrows proxy failures instead of hiding them", async () => {
  const account = { email: "proxy-fail@example.com", password: "pw", refreshToken: "rt", accessToken: "" };
  await assert.rejects(
    renewAccount(account, {
      refreshOAuth: async () => {
        throw asProxyFailure(new Error("connect ECONNREFUSED"), "http://user:s3cret@127.0.0.1:2260");
      },
      authenticate: async () => { throw new Error("must not fall through to password login"); },
      verify: async () => ({ accepted: true }),
      save: async (rec) => rec,
    }),
    (err) => {
      assert.equal(err.code, "proxy_failure");
      assert.match(err.message, /127\.0\.0\.1:2260/);
      assert.equal(err.message.includes("s3cret"), false);
      return true;
    },
  );
});

test("renewAccount still falls back to password login on non-proxy refresh errors", async () => {
  const account = { email: "fallback@example.com", password: "pw", refreshToken: "rt", accessToken: "" };
  const renewed = await renewAccount(account, {
    refreshOAuth: async () => { throw new Error("upstream rejected the refresh token"); },
    authenticate: async () => ({ tokens: { access: "tok123" } }),
    verify: async () => ({ accepted: true }),
    save: async (rec) => rec,
  });
  assert.equal(renewed.accessToken, "tok123");
});

test("poolFetch passes the configured proxy to reauthentication", async () => {
  const expired = { email: "exp@example.com", password: "p", accessToken: jwt(-300, "exp@example.com") };
  let seenProxy = null;
  const res = await poolFetch(CODEX_BASE + "/responses",
    { body: '{"model":"gpt-6","input":"hi"}', method: "POST" },
    {
      read: async () => [expired],
      proxy: "http://127.0.0.1:7890",
      reauthenticate: async (acc, opts) => {
        seenProxy = opts?.proxy;
        return { ...acc, accessToken: jwt(3600, acc.email) };
      },
      fetcher: async () => new Response("data: ok\n\n", { status: 200 }),
    });
  assert.equal(res.status, 200);
  assert.equal(seenProxy, "http://127.0.0.1:7890");
});
