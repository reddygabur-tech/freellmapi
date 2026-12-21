import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDashboardSender } from '../ipc-trust.js';

const src = (f: string) => readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', f), 'utf8');

// The dashboard session waives the password on key export/reveal, so it must
// never reach a process command line (readable by every OS user via ps or
// /proc/<pid>/cmdline) and only the dashboard window may fetch it over IPC.

describe('dashboard session token stays off the command line', () => {
  it('window.ts passes no token in additionalArguments', () => {
    const window = src('window.ts');
    expect(window).not.toMatch(/--freeapi-token/);
    expect(window).toMatch(/additionalArguments: \[`--freeapi-version=/);
  });

  it('preload.ts reads the token over IPC, not process.argv', () => {
    const preload = src('preload.ts');
    expect(preload).not.toMatch(/--freeapi-token/);
    expect(preload).toMatch(/ipcRenderer\.sendSync\('freeapi:initial-session-token'\)/);
  });

  it('main.ts gates both session channels on the dashboard sender', () => {
    const main = src('main.ts');
    expect(main).toMatch(/ipcMain\.handle\('freeapi:session-token', \(e\) => \{\s*if \(!fromDashboard\(e\)\) return null;/);
    expect(main).toMatch(/ipcMain\.on\('freeapi:initial-session-token', \(e\) => \{\s*e\.returnValue = fromDashboard\(e\)/);
  });
});

describe('isDashboardSender', () => {
  const dash = { id: 1 };
  const popover = { id: 2 };

  it('accepts the dashboard window on the local dashboard origin', () => {
    expect(isDashboardSender(dash, dash, 'http://127.0.0.1:31415/keys', 31415)).toBe(true);
  });

  it('accepts the dashboard during preload, before the frame reports a URL', () => {
    expect(isDashboardSender(dash, dash, '', 31415)).toBe(true);
    expect(isDashboardSender(dash, dash, undefined, 31415)).toBe(true);
  });

  it('refuses any other renderer', () => {
    expect(isDashboardSender(popover, dash, 'http://127.0.0.1:31415/', 31415)).toBe(false);
  });

  it('refuses when no dashboard window is open', () => {
    expect(isDashboardSender(dash, null, 'http://127.0.0.1:31415/', 31415)).toBe(false);
  });

  it('refuses the dashboard window once it shows another origin', () => {
    expect(isDashboardSender(dash, dash, 'http://127.0.0.1:9999/', 31415)).toBe(false);
    expect(isDashboardSender(dash, dash, 'https://evil.example/', 31415)).toBe(false);
    expect(isDashboardSender(dash, dash, 'file:///tmp/x.html', 31415)).toBe(false);
    expect(isDashboardSender(dash, dash, 'not a url', 31415)).toBe(false);
  });
});
