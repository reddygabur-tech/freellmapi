// @vitest-environment jsdom
//
// #1399: the desktop app's dashboard opened in a normal browser tab has no
// preload bridge. When the server reports `desktop: true` AND the tab was opened
// by the tray's "Open in Browser" (a one-time nonce in #desktop-signin=), the
// gate trades the nonce at /api/auth/desktop-session and never shows the Sign
// In form. Without a nonce — or without the flag (web and Docker) — it does not
// ask: being on this computer is not a credential.
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { I18nProvider } from '@/i18n'
import { AuthGate } from './auth-gate'

const MINTED = 'minted-desktop-session'
const OLDER = 'session-from-an-earlier-launch'

let root: Root
let container: HTMLDivElement
let desktopFlag: boolean
let sessionCalls: number
let sentNonces: unknown[]
const NONCE = 'ab'.repeat(32)

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

async function flush() {
  for (let i = 0; i < 6; i++) {
    await act(async () => { await new Promise(r => setTimeout(r, 0)) })
  }
}

function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={client}>
        <I18nProvider initialLocale="en">
          <AuthGate><div data-testid="app">dashboard</div></AuthGate>
        </I18nProvider>
      </QueryClientProvider>,
    )
  })
}

beforeAll(() => {
  ;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
})

beforeEach(() => {
  container = document.createElement('div')
  document.body.appendChild(container)
  root = createRoot(container)
  desktopFlag = true
  sessionCalls = 0
  sentNonces = []
  window.history.replaceState(null, '', `/#desktop-signin=${NONCE}`)
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    if (url.endsWith('/api/auth/desktop-session')) {
      sessionCalls++
      sentNonces.push(JSON.parse(String(init?.body ?? '{}')).nonce)
      return desktopFlag ? json({ token: MINTED }) : json({ error: { message: 'forbidden' } }, 403)
    }
    if (url.endsWith('/api/auth/status')) {
      const auth = new Headers(init?.headers).get('Authorization')
      const ok = auth === `Bearer ${MINTED}` || auth === `Bearer ${OLDER}`
      return json({ needsSetup: false, authenticated: ok, email: ok ? 'desktop@localhost' : null, desktop: desktopFlag })
    }
    return json({ error: { message: `unexpected ${url}` } }, 404)
  }))
})

afterEach(() => {
  act(() => root.unmount())
  container.remove()
  localStorage.clear()
  window.history.replaceState(null, '', '/')
  vi.unstubAllGlobals()
})

describe('AuthGate in a browser tab on a desktop install (#1399)', () => {
  it('signs in through the server and never shows the Sign In form', async () => {
    mount()
    await flush()
    expect(sessionCalls).toBe(1)
    expect(sentNonces).toEqual([NONCE])
    // The single-use nonce is stripped from the address bar.
    expect(window.location.hash).toBe('')
    expect(container.querySelector('[data-testid="app"]')).not.toBeNull()
    expect(container.querySelector('input[type="password"]')).toBeNull()
  })

  it('keeps the Sign In form when the server does not report a desktop install', async () => {
    desktopFlag = false
    mount()
    await flush()
    expect(sessionCalls).toBe(0)
    expect(container.querySelector('[data-testid="app"]')).toBeNull()
    expect(container.querySelector('input[type="password"]')).not.toBeNull()
  })
  it('does not ask for a session without the tray nonce, and shows the Sign In form', async () => {
    window.history.replaceState(null, '', '/')
    mount()
    await flush()
    expect(sessionCalls).toBe(0)
    expect(container.querySelector('[data-testid="app"]')).toBeNull()
    expect(container.querySelector('input[type="password"]')).not.toBeNull()
  })

  it('keeps any other fragment when it strips the nonce', async () => {
    window.history.replaceState(null, '', `/keys?x=1#desktop-signin=${NONCE}&tab=2`)
    mount()
    await flush()
    expect(sentNonces).toEqual([NONCE])
    expect(window.location.pathname + window.location.search + window.location.hash).toBe('/keys?x=1#tab=2')
  })
  it('redeems the tray nonce even when the browser still holds an older session', async () => {
    localStorage.setItem('freellmapi_dashboard_token', OLDER)
    mount()
    await flush()
    expect(sessionCalls).toBe(1)
    expect(localStorage.getItem('freellmapi_dashboard_token')).toBe(MINTED)
    expect(container.querySelector('[data-testid="app"]')).not.toBeNull()
  })

  it('keeps an existing session and asks for nothing when there is no nonce', async () => {
    window.history.replaceState(null, '', '/')
    localStorage.setItem('freellmapi_dashboard_token', OLDER)
    mount()
    await flush()
    expect(sessionCalls).toBe(0)
    expect(container.querySelector('[data-testid="app"]')).not.toBeNull()
  })
})
