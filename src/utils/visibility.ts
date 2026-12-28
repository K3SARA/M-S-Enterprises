// True while the user can see this page. Background refresh timers check it so a
// tab left open in the background (or overnight) does not keep calling the
// server. That lets the host put the server to sleep when nobody is using it.
export function isPageVisible(): boolean {
  return typeof document === 'undefined' || document.visibilityState !== 'hidden';
}
