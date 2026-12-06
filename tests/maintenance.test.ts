import { describe, expect, it } from 'vitest';
import {
  extractHtmlAssetHosts,
  extractOidcHosts,
  filterPassiveCandidates,
  parseCspDirectives,
  parseCspHeader,
  probeAuthRedirects,
} from '../src/maintenance.js';
import type { DenylistConfig, EntitySource } from '../src/types.js';

describe('parseCspDirectives & parseCspHeader', () => {
  it('extracts hostnames and maps directives to suggested roles', () => {
    const header = [
      "default-src 'self' https://fallback.bankcdn.com",
      "connect-src 'self' https://api.bank-gateway.io:8443/v1 wss://ws.bank-gateway.io",
      "script-src 'unsafe-inline' https://*.static-assets.net/js/ data:",
      'img-src https://img.bankcdn.com *',
      'font-src https://fonts.bankcdn.com',
      'style-src https://styles.bankcdn.com',
      'frame-src https://3ds.auth-partner.com/challenge',
      "form-action 'self' https://sso.auth-partner.com/login",
    ].join('; ');

    const signals = parseCspDirectives(header);
    expect(signals).toEqual([
      { domain: 'fallback.bankcdn.com', suggestedRole: 'static', signal: 'csp:default-src' },
      { domain: 'api.bank-gateway.io', suggestedRole: 'api', signal: 'csp:connect-src' },
      { domain: 'ws.bank-gateway.io', suggestedRole: 'api', signal: 'csp:connect-src' },
      { domain: 'static-assets.net', suggestedRole: 'static', signal: 'csp:script-src' },
      { domain: 'img.bankcdn.com', suggestedRole: 'static', signal: 'csp:img-src' },
      { domain: 'fonts.bankcdn.com', suggestedRole: 'static', signal: 'csp:font-src' },
      { domain: 'styles.bankcdn.com', suggestedRole: 'static', signal: 'csp:style-src' },
      { domain: '3ds.auth-partner.com', suggestedRole: 'auth', signal: 'csp:frame-src' },
      { domain: 'sso.auth-partner.com', suggestedRole: 'auth', signal: 'csp:form-action' },
    ]);

    expect(parseCspHeader(header)).toEqual([
      '3ds.auth-partner.com',
      'api.bank-gateway.io',
      'fallback.bankcdn.com',
      'fonts.bankcdn.com',
      'img.bankcdn.com',
      'sso.auth-partner.com',
      'static-assets.net',
      'styles.bankcdn.com',
      'ws.bank-gateway.io',
    ]);
  });
});

describe('extractHtmlAssetHosts', () => {
  it('extracts external script, link, and form hosts and ignores relative/non-http URLs', () => {
    const html = `
      <!doctype html>
      <html>
        <head>
          <link rel="stylesheet" href="https://cdn.bank-assets.com/app.css" />
          <link rel="icon" href="/favicon.ico" />
          <script src="//js.bank-assets.com/bundle.js"></script>
          <script src="data:text/javascript,void(0)"></script>
        </head>
        <body>
          <form method="post" action='https://id.bank-sso.com/authenticate'>
            <input type="submit" />
          </form>
          <form action="/local-submit"></form>
        </body>
      </html>
    `;

    expect(extractHtmlAssetHosts(html)).toEqual([
      { domain: 'js.bank-assets.com', suggestedRole: 'static', signal: 'html:script' },
      { domain: 'cdn.bank-assets.com', suggestedRole: 'static', signal: 'html:link' },
      { domain: 'id.bank-sso.com', suggestedRole: 'auth', signal: 'html:form' },
    ]);
  });
});

describe('extractOidcHosts', () => {
  it('extracts issuer, authorization_endpoint, and token_endpoint hosts as auth', () => {
    const oidc = {
      issuer: 'https://auth.example-bank.com',
      authorization_endpoint: 'https://login.example-sso.net/oauth2/authorize',
      token_endpoint: 'https://token.example-sso.net/oauth2/token',
      userinfo_endpoint: 'https://ignored.example.com/userinfo',
    };

    expect(extractOidcHosts(oidc)).toEqual([
      { domain: 'auth.example-bank.com', suggestedRole: 'auth', signal: 'oidc:issuer' },
      { domain: 'login.example-sso.net', suggestedRole: 'auth', signal: 'oidc:authorization_endpoint' },
      { domain: 'token.example-sso.net', suggestedRole: 'auth', signal: 'oidc:token_endpoint' },
    ]);
  });

  it('returns empty array for invalid payloads', () => {
    expect(extractOidcHosts(null)).toEqual([]);
    expect(extractOidcHosts('not-an-object')).toEqual([]);
    expect(extractOidcHosts({ issuer: 'not-a-url' })).toEqual([]);
  });
});

describe('probeAuthRedirects', () => {
  it('follows redirects manually up to maxRedirects and records intermediate and final hosts', async () => {
    const responses: Record<string, Response> = {
      'https://bank.com/login': new Response(null, {
        status: 302,
        headers: { location: 'https://sso.bank-id.com/start' },
      }),
      'https://sso.bank-id.com/start': new Response(null, {
        status: 302,
        headers: { location: 'https://bank.okta.com/oauth2/v1/authorize' },
      }),
      'https://bank.okta.com/oauth2/v1/authorize': new Response('ok', { status: 200 }),
    };

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      const res = responses[url];
      if (!res) throw new Error(`Unexpected URL: ${url}`);
      return res;
    };

    const result = await probeAuthRedirects('https://bank.com/login', {
      maxRedirects: 5,
      fetchFn: mockFetch,
    });

    expect(result.wafBlocked).toBe(false);
    expect(result.error).toBeUndefined();
    const domains = Array.from(new Set(result.signals.map((s) => s.domain))).sort();
    expect(domains).toEqual(['bank.okta.com', 'sso.bank-id.com']);
    expect(result.signals.every((s) => s.suggestedRole === 'auth' && s.signal === 'auth-redirect')).toBe(true);
  });

  it('flags wafBlocked on 403/429 responses', async () => {
    const mockFetch: typeof fetch = async () => new Response('Forbidden', { status: 403 });
    const result = await probeAuthRedirects('https://bank.com/login', { fetchFn: mockFetch });
    expect(result.wafBlocked).toBe(true);
  });
});

describe('filterPassiveCandidates', () => {
  const entity: EntitySource = {
    id: 'demo-bank',
    name: 'Demo Bank',
    category: 'bank-us',
    region: 'US',
    filePath: '/tmp/demo-bank.yaml',
    domains: [
      { domain: 'demobank.com', type: 'suffix', role: 'primary' },
      { domain: 'exact.partner-known.com', type: 'exact', role: 'auth' },
    ],
  };

  const denylist: DenylistConfig = {
    domains: [
      { domain: 'cloudfront.net', reason: 'Shared CDN', policy: 'block' },
      { domain: 'okta.com', reason: 'Multi-tenant Okta', policy: 'exact-only' },
    ],
  };

  it('filters self-domains and denylisted domains, keeps exact-only tenant subdomains, and merges signals with role priority', () => {
    const candidates = filterPassiveCandidates(
      [
        // Self-covered by suffix
        { domain: 'api.demobank.com', suggestedRole: 'api', signal: 'csp:connect-src' },
        // Self-covered by exact
        { domain: 'exact.partner-known.com', suggestedRole: 'auth', signal: 'auth-redirect' },
        // Blocked by block policy (both root and subdomain)
        { domain: 'd123.cloudfront.net', suggestedRole: 'static', signal: 'html:script' },
        // Blocked by exact-only policy (root domain)
        { domain: 'okta.com', suggestedRole: 'auth', signal: 'csp:form-action' },
        // Allowed strict tenant subdomain of exact-only
        { domain: 'demobank.okta.com', suggestedRole: 'auth', signal: 'auth-redirect' },
        // Actionable cross-apex candidate with multiple signals (auth should win over static & api)
        { domain: 'cdn.demobank-assets.com', suggestedRole: 'static', signal: 'html:script' },
        { domain: 'cdn.demobank-assets.com', suggestedRole: 'api', signal: 'csp:connect-src' },
        { domain: 'cdn.demobank-assets.com', suggestedRole: 'auth', signal: 'csp:frame-src' },
      ],
      entity,
      denylist,
    );

    expect(candidates).toEqual([
      {
        domain: 'cdn.demobank-assets.com',
        apex: 'demobank-assets.com',
        suggestedRole: 'auth',
        signals: ['csp:connect-src', 'csp:frame-src', 'html:script'],
      },
      {
        domain: 'demobank.okta.com',
        apex: 'okta.com',
        suggestedRole: 'auth',
        signals: ['auth-redirect'],
      },
    ]);
  });
});
