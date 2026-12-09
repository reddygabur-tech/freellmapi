// Whether a request reached us from this machine.
//
// The socket peer address is the only value a caller cannot set, so that is what
// decides locality. A forwarded hop can never grant it, but it can withdraw it: the
// deployment this project documents puts a reverse proxy on the same host, which
// makes every request look local at the socket.
//
// X-Forwarded-For is a list that each proxy APPENDS to, so the RIGHT-most hop is the
// one the nearest proxy saw, while everything to its left arrived in the request and
// is caller-controlled. Reading the left-most hop (as this code used to) let a remote
// client send `X-Forwarded-For: 127.0.0.1` through an appending proxy and be treated
// as local.

export const isLoopbackAddress = (value: string | undefined): boolean => {
  let address = (value ?? '').trim();
  // Node reports IPv4 loopback over a dual-stack socket as "::ffff:127.0.0.1".
  if (address.startsWith('::ffff:')) address = address.slice(7);
  if (address === '::1') return true;
  // Only a real 127.0.0.0/8 address: four decimal octets, each 0-255.
  const octets = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(address);
  return octets !== null && octets.slice(1).every(octet => Number(octet) <= 255);
};

// The hop appended by the nearest proxy, or '' when the header carries no hop.
export const forwardedPeerAddress = (
  header: string | string[] | undefined,
): string => {
  const hops = (Array.isArray(header) ? header.join(',') : (header ?? ''))
    .split(',')
    .map((hop) => hop.trim())
    .filter((hop) => hop.length > 0);
  return hops.length > 0 ? hops[hops.length - 1] : '';
};

type TrustFn = (address: string, hopIndex: number) => boolean;

// The parts of an Express request (and its app, for the TRUST_PROXY and
// ALLOWED_HOSTS settings createApp stores) that locality depends on.
export type LocalityRequest = {
  socket?: { remoteAddress?: string };
  headers: Record<string, string | string[] | undefined>;
  app?: { get?: (setting: string) => unknown };
};

const appSetting = (req: LocalityRequest, setting: string): unknown =>
  typeof req.app?.get === 'function' ? req.app.get(setting) : undefined;

// The client address as the configured proxies vouch for it, walking
// [socket, right-most hop, ..., left-most hop] the way Express's `trust proxy`
// does: the first address that is not a trusted proxy is the client. Returns
// null when no trustworthy client can be named: no hop at all, an empty hop, or
// every address in the chain trusted (fewer hops than TRUST_PROXY=<n> promises).
const trustedClientAddress = (
  socketAddress: string,
  header: string | string[] | undefined,
  trust: TrustFn,
  trustAll: boolean,
): string | null => {
  const raw = (Array.isArray(header) ? header.join(',') : (header ?? '')).trim();
  if (raw === '') return null;
  const hops = raw.split(',').map((hop) => hop.trim());
  if (hops.some((hop) => hop === '')) return null;
  const chain = [socketAddress, ...hops.reverse()];
  // The socket must be a configured proxy: an unlisted local proxy that sends
  // X-Forwarded-For would otherwise be named as the (loopback) client.
  if (!trust(chain[0], 0)) return null;
  for (let i = 1; i < chain.length; i++) {
    if (!trust(chain[i], i)) return chain[i];
  }
  // TRUST_PROXY=true trusts every hop, so Express names the left-most entry,
  // which the caller can write. It only counts as local when no hop anywhere
  // in the chain is remote.
  if (trustAll) return chain.every((hop) => isLoopbackAddress(hop)) ? chain[chain.length - 1] : null;
  return null;
};

// Network locality only. When TRUST_PROXY is configured (the app's `trust proxy`
// setting, or `trustProxy` passed in), the operator has said a proxy sits in
// front, so a loopback socket proves nothing: X-Forwarded-For must be present
// and the hop at the configured depth decides. A proxy that omits the header,
// or a chain of local proxies whose last hop is 127.0.0.1, fails closed.
export const isLoopbackRequest = (
  req: LocalityRequest,
  trustProxy: unknown = appSetting(req, 'trust proxy'),
): boolean => {
  const socketAddress = req.socket?.remoteAddress;
  if (!isLoopbackAddress(socketAddress)) return false;
  const header = req.headers['x-forwarded-for'];

  if (trustProxy !== undefined && trustProxy !== false) {
    const trust = compileTrust(trustProxy, req);
    if (!trust) return false;
    const client = trustedClientAddress(socketAddress ?? '', header, trust, trustProxy === true);
    return client !== null && isLoopbackAddress(client);
  }

  const forwarded = forwardedPeerAddress(header);
  // No hop at all: the socket was the client. With a hop, only the proxy's own
  // observation counts, and anything that is not loopback (including a value this
  // module cannot parse, such as an address carrying a port) is refused.
  return forwarded === '' || isLoopbackAddress(forwarded);
};

// Express compiles `trust proxy` into `trust proxy fn`; a hop count and `true`
// are compiled here so callers can pass the raw setting without an app.
const compileTrust = (trustProxy: unknown, req: LocalityRequest): TrustFn | null => {
  if (trustProxy === true) return () => true;
  if (typeof trustProxy === 'number' && Number.isInteger(trustProxy) && trustProxy > 0) {
    return (_address, hopIndex) => hopIndex < trustProxy;
  }
  const fromApp = appSetting(req, 'trust proxy fn');
  if (fromApp !== undefined && appSetting(req, 'trust proxy') === trustProxy && typeof fromApp === 'function') {
    return fromApp as TrustFn;
  }
  return null;
};

// ── Browser checks (DNS rebinding) ──────────────────────────────────────────
// A DNS-rebinding page (evil.example re-resolved to 127.0.0.1) reaches this
// server from the loopback socket, because the operator's own browser sends
// the request. It still sends its own name in Host, and a page on another site
// is named by Sec-Fetch-Site / Origin. ALLOWED_HOSTS widens the accepted names
// (createApp stores it as the `allowed hosts` setting); `*` does not, because
// it would hand loopback trust to every rebinding name.
const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1']);

const hostnameOf = (value: string | undefined): string | null => {
  if (!value) return null;
  try {
    const host = new URL(value.includes('://') ? value : `http://${value}`).hostname.toLowerCase();
    return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  } catch {
    return null;
  }
};

const localHostnames = (req: LocalityRequest): Set<string> => {
  const extra = appSetting(req, 'allowed hosts');
  if (!Array.isArray(extra)) return LOCAL_HOSTNAMES;
  const names = extra
    .filter((h): h is string => typeof h === 'string')
    .map((h) => h.trim().toLowerCase())
    .filter((h) => h !== '' && h !== '*');
  return names.length === 0 ? LOCAL_HOSTNAMES : new Set([...LOCAL_HOSTNAMES, ...names]);
};

export const hasLocalHostHeader = (req: LocalityRequest): boolean => {
  const header = req.headers.host;
  const host = hostnameOf(typeof header === 'string' ? header : undefined);
  return host !== null && localHostnames(req).has(host);
};

export const isCrossSiteRequest = (req: LocalityRequest): boolean => {
  const site = req.headers['sec-fetch-site'];
  if (typeof site === 'string' && site !== 'same-origin' && site !== 'none') return true;
  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin !== 'null') {
    const originHost = hostnameOf(origin);
    if (originHost === null || !localHostnames(req).has(originHost)) return true;
  }
  return false;
};

// Every loopback-trust decision (Ollama open-loopback, the first-run setup-code
// exemption, desktop sign-in, the desktop key reveal/export re-auth skip) goes
// through this: from this machine, addressed by a local name, and not sent by
// another site's page.
export const isTrustedLocalRequest = (req: LocalityRequest): boolean =>
  isLoopbackRequest(req) && hasLocalHostHeader(req) && !isCrossSiteRequest(req);
