// Who may ask the main process for a dashboard session over IPC. The session
// is the keys to the install (export and reveal skip the password for it), so
// only the dashboard window, showing the local dashboard, gets one — not the
// popover, not a stray window, not a frame that navigated somewhere else.
export function isDashboardSender(
  sender: unknown,
  dashboard: unknown,
  frameUrl: string | undefined,
  port: number,
): boolean {
  if (!dashboard || sender !== dashboard) return false;
  // During the preload's synchronous fetch the frame may not report its URL
  // yet; the webContents identity above already pins it to the dashboard.
  if (!frameUrl) return true;
  try {
    return new URL(frameUrl).origin === `http://127.0.0.1:${port}`;
  } catch {
    return false;
  }
}
