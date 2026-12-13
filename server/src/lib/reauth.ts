import type { Request, Response } from 'express';
import { verifyCredentials, recordReauthFailure, clearReauthFailures, isDesktopTrustedSession } from '../services/auth.js';
import { isTrustedLocalRequest } from './loopback.js';

// Is the caller connecting from this machine? The socket peer decides, and a
// same-host reverse proxy's own X-Forwarded-For hop can withdraw locality but
// never grant it (lib/loopback.ts, #1884). Reading the socket alone made every
// request through such a proxy look local. Behind TRUST_PROXY the forwarded
// hop is required, and the Host/Origin must be local so a DNS-rebinding page
// does not count.
const isLocalRemote = (req: Request): boolean => isTrustedLocalRequest(req);

// #786: the desktop build has no user-set password (its machine user's password
// is random and never shown), so re-verification would lock desktop users out of
// reading their own keys. The embedder marks the process
// (desktop/src/server-host.ts) and the password-gated endpoints skip re-auth for
// it — but ONLY for a request from this machine. The desktop app can bind
// 0.0.0.0 through its LAN-access toggle, and a remote viewer on that LAN still
// has to prove the password before it can lift a key.
//
// Loopback alone is not proof of being the desktop user: any local process or
// other OS user can reach 127.0.0.1. So the waiver also needs a session the
// desktop shell itself minted during this launch (its window over IPC, or a
// browser tab via the tray's one-time nonce). Any other session, including one
// minted before this build, must re-enter the password.
function sessionToken(req: Request): string | undefined {
  return req.headers.authorization?.replace(/^Bearer\s+/i, '')
    ?? (req.headers['x-dashboard-token'] as string | undefined);
}

export function skipsReauth(req: Request): boolean {
  return process.env.FREEAPI_DESKTOP === '1'
    && isLocalRemote(req)
    && isDesktopTrustedSession(sessionToken(req));
}

// Re-verify the dashboard password for an endpoint a stolen session alone must
// not reach: plaintext-key export and reveal, and anything that can redirect
// provider traffic (and so the provider keys it carries) somewhere new. Wrong
// guesses count toward the shared strike limit, so a stolen session cannot be
// used to test passwords until one works (#1885): the third wrong password
// signs the session out. Returns true when the request may go on; otherwise
// the response has been sent.
export function passesReauth(req: Request, res: Response, action: string): boolean {
  if (skipsReauth(req)) return true;
  const user = (req as any).user as { userId: number; email: string };
  const password = req.headers['x-reauth-password'] as string | undefined;
  if (!password) {
    res.status(403).json({ error: { message: `Password verification required to ${action}`, type: 'authentication_error' } });
    return false;
  }
  if (!verifyCredentials(user.email, password)) {
    if (recordReauthFailure(user.userId, sessionToken(req))) {
      res.status(401).json({ error: { message: 'Too many incorrect attempts. You have been signed out.', type: 'authentication_error' } });
    } else {
      res.status(403).json({ error: { message: `Password verification required to ${action}`, type: 'authentication_error' } });
    }
    return false;
  }
  clearReauthFailures(user.userId);
  return true;
}
