// Stand-in for the MCP authorization server: short-lived HMAC-signed access
// tokens with sub, aud (the MCP server's resource URL), client_id and exp.
// A real server would verify JWTs from its authorization server instead
// (see the Neon OAuth demo for that half); what matters here is which
// claims the MCP server trusts.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export function createIssuer(key = randomBytes(32)) {
  const sign = (body) => createHmac('sha256', key).update(body).digest('base64url');
  return {
    issue({ sub, aud, clientId, ttlS = 600 }) {
      const body = Buffer.from(JSON.stringify({
        sub, aud, client_id: clientId, exp: Math.floor(Date.now() / 1000) + ttlS,
      })).toString('base64url');
      return `${body}.${sign(body)}`;
    },
    // Returns the claims, or null for a bad signature or an expired token.
    // The audience is checked by the caller so the break variant can skip it.
    verify(token) {
      const [body, sig] = String(token).split('.');
      if (!body || !sig) return null;
      const want = Buffer.from(sign(body));
      const got = Buffer.from(sig);
      if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
      let claims;
      try { claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
      if (typeof claims.exp !== 'number' || claims.exp < Date.now() / 1000) return null;
      if (typeof claims.sub !== 'string' || !claims.sub) return null;
      return claims;
    },
  };
}
