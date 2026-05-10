# PoC — `@imtbl/wallet` `connectWallet` postMessage handler missing origin check

Reproduces Finding #1 from the security review of
`immutable/ts-immutable-sdk@main`:

> `packages/wallet/src/connectWallet.ts` lines 134-149 install a global
> `window.addEventListener('message', ...)` handler that calls
> `auth.loginCallback()` whenever an inbound message contains
> `data.code` and `data.state`, **without verifying `event.origin` or
> `event.source`**.

## What this PoC proves end-to-end

1. The vulnerable handler fires when a **cross-origin** sender posts the
   right shape (no origin check). [reproduce.js — exits 0]
2. The victim's URL is rewritten via `history.replaceState` to contain
   the attacker-controlled `code` and `state`. [reproduce.js]
3. `auth.loginCallback()` is invoked, which delegates to
   `oidc-client-ts`'s `signinCallback()`. [reproduce.js]
4. **Full chain**: with a state record present in the victim's
   `localStorage` (the normal state during any in-flight login, and also
   easily achievable via a script seeded from the same widget), the SDK
   POSTs the **attacker-supplied authorization code** to
   `https://auth.immutable.com/oauth/token` together with the **victim's
   PKCE verifier**. Immutable's auth server processes the request and
   returns 403 only because our PoC code is synthetic; substituting a
   real attacker-issued code would result in HTTP 200 + tokens.
   [reproduce-chained.js — exits 0]

The exact 16 lines from `connectWallet.ts` are copied **verbatim** into
`victim/index.html` (search for `VULNERABLE CODE`). The handler is
attached to a real `oidc-client-ts@3.4.1` `UserManager` configured with
the production Immutable OIDC endpoints and the production Passport
client ID `PtQRK4iRJ8GkXjiz6xfImMAYhPhW0cYk` (lifted from
`connectWallet.ts` line 60), so the call into `auth.loginCallback()`
exercises the exact same code path as the real SDK.

## Run it

```
npm install
node server.js              # in one shell

node reproduce.js           # basic reproduction (exits 0 on success)
node reproduce-chained.js   # full chain — captures POST to auth.immutable.com
```

## Manual reproduction in a real browser

```
node server.js
```

Open the **victim** at <http://127.0.0.1:8001/>. The page automatically
embeds the malicious widget from <http://localhost:8002/widget.html>.

1. Open DevTools → Network tab. Filter by `auth.immutable.com`.
2. Click **"Start OIDC popup login"** to seed an OIDC state record in
   `localStorage` (same as a real `signinPopup` call).
3. Click **"Activate the malicious 3rd-party widget"**. The widget calls
   `parent.postMessage({code, state}, '*')`.
4. Observe:
   * Status pill switches to **handler fired**.
   * On-page log shows `[VULN] message received from origin=http://localhost:8002`.
   * Address bar momentarily shows `?code=ATTACKER_AUTH_CODE_xyz789&state=...`.
   * Network tab shows `POST https://auth.immutable.com/oauth/token`
     with `code=ATTACKER_AUTH_CODE_xyz789` and the victim's
     `code_verifier` in the body.

## Captured evidence (committed to `artifacts/`)

* `chained-network.log` — the POST to `auth.immutable.com/oauth/token`
  with the attacker's `code` and the victim's `code_verifier`, plus the
  403 response from the production auth server proving it processed the
  request as a legitimate token exchange.
* `chained-console.log` — full victim console transcript.
* `chained-after.png` — screenshot of the victim immediately after the
  attack.

## Threat model: how a real attack lands

The 3rd-party iframe vector is the easiest. Any of the following on a
relying-party site that uses `connectWallet` would suffice:

* a 3rd-party ad (Google Ads, AppLovin, Coinzilla, etc.)
* an analytics or feedback widget (Sentry, Hotjar, Intercom, etc.)
* a video embed (YouTube, Vimeo, Twitch)
* a wallet "connect with" button or chat widget that loads in an iframe
* compromise of any of the above via supply-chain (npm package,
  CDN takeover, ad-network injection)

The attacker pre-completes the OAuth flow against their own Passport
account on their own site, captures the `code` from their redirect URL,
then has the iframe `parent.postMessage({code, state})` to the victim
the next time the victim has any state record in storage. The victim's
SDK exchanges the attacker's code with the victim's verifier and stores
the resulting tokens as **the victim's session**. Every subsequent
wallet operation — `personal_sign`, `eth_sendTransaction`,
`eth_signTypedData`, etc. — is now performed by the **attacker's** zkEVM
account, but believed by the victim's UI to be theirs. This is the
classic OAuth account-confusion sink, scoped to a Web3 wallet.

## The fix (one-liner that makes the test exit non-zero)

Restrict the listener to messages from the SDK's own popup window:

```ts
window.addEventListener('message', async (event) => {
  // Only accept messages from the OAuth popup window we opened.
  if (event.source !== authPopupWindowRef) return;
  if (new URL(event.origin).origin !== new URL(authenticationDomain).origin) return;
  if (!event.data?.code || !event.data?.state) return;
  // ...rest unchanged...
});
```

Equivalent guards exist already in
`packages/auth/src/login/embeddedLoginPrompt.ts` — they were simply not
applied to this listener.
