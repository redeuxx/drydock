// DRYDOCK CLIENT
//
// Loaded with defer after htmx and the hx-csp extension. The CSP forbids inline
// scripts and eval, and templates never use hx-on, so all client behaviour lives here.
//
// Logged-in pages inherit hx-target="#main", hx-select="#main" and hx-swap="outerHTML"
// from <body>. htmx 4 swaps 4xx and 5xx responses by default, and every HTML error page
// the server renders has a #main, so validation errors (422), conflicts (409), the
// re-auth form (403) and other HTML error pages replace the main column safely.
// Responses that cannot be swapped are handled below instead.

const LOGIN_PATH = "/login";

function clientErrorBox(): HTMLElement | null {
  return document.getElementById("client-error");
}

// askPassword adds a link to the password form, in a new tab so this page keeps what was typed.
function showClientError(message: string, askPassword = false): void {
  const box = clientErrorBox();
  const text = box?.querySelector<HTMLElement>("[data-message]");
  if (!box || !text) {
    return;
  }
  text.textContent = message; // never innerHTML: the message may echo server text
  const link = box.querySelector<HTMLElement>("[data-reauth]");
  if (link) link.hidden = !askPassword;
  box.hidden = false;
}

function hideClientError(): void {
  const box = clientErrorBox();
  if (box) {
    box.hidden = true;
  }
}

// LIVE REGIONS LOADED IN PLACE
//
// A region such as the host page's container inventory (aria-live, aria-busy="true")
// loads its own content with hx-get. Failures are written into the region as text, since
// an error page has no fragment for its hx-select to pick.

function isRegion(target: unknown): target is HTMLElement {
  return target instanceof HTMLElement && target.hasAttribute("aria-live");
}

function regionFailed(region: HTMLElement, message: string): void {
  region.textContent = message;
  region.setAttribute("aria-busy", "false");
}

// FORM FIELDS FILLED IN PLACE
//
// A field such as the SFTP host key (data-field-region) can fill itself from the server
// (hx-select picks it from the whole page). A 422 page holds the field with its error; any
// other error page does not, and swapping it would delete the field, so it is shown in the
// client error box instead. When that page is the password form (reauth.html), the box links
// to it. After a swap, focus moves to the field's result.

function isFieldRegion(target: unknown): target is HTMLElement {
  return target instanceof HTMLElement && target.hasAttribute("data-field-region");
}

// POLLERS
//
// Elements that refresh themselves with hx-trigger "every Ns": a log poller (new lines
// every 2 seconds: #log-poller for a run's log, routes/runs.py, and [data-log-poller] for
// containers' logs, routes/logs.py) and every [data-poller] region, such as
// the dashboard's environment cards, whose attribute names them in error messages. Polls
// are background traffic: they never hide an error left by a user action, a failing poll
// shows its error once instead of re-announcing it on every poll, and an error answer
// never replaces the poller, which keeps retrying. They carry X-Drydock-Poll, so they
// never keep an idle session alive (security/sessions.py), and they skip their turn
// while the tab is hidden. New log lines scroll the log (the poller's [role=log]) to the
// bottom only if the reader was already there, and a log with data-max-lines drops its
// oldest lines past that count. A failing container log names its reason
// (X-Drydock-Reason).

const POLLER_ID = "log-poller";
const POLL_HEADER = "X-Drydock-Poll";
let followLog = true;
let followed: HTMLElement | null = null; // the log a poller's swap appends to
let pollErrorShown = false;

// A poll's swap would take the focus of someone using the keyboard in the region, so it
// waits until they have been still this long. Only :focus-visible counts, which a click on
// a button, link, or checkbox does not give.
const KEYBOARD_IDLE_MS = 60_000;
let lastKeyboardUse = 0;

for (const type of ["keydown", "focusin"]) {
  document.addEventListener(type, () => (lastKeyboardUse = Date.now()), true);
}

function keyboardIn(region: Element): boolean {
  return Date.now() - lastKeyboardUse < KEYBOARD_IDLE_MS && region.querySelector(":focus-visible") !== null;
}

function isLogPoller(element: unknown): boolean {
  return element instanceof Element && (element.id === POLLER_ID || element.hasAttribute("data-log-poller"));
}

function isPoller(element: unknown): boolean {
  return isLogPoller(element) || (element instanceof Element && element.hasAttribute("data-poller"));
}

function pollerName(element: unknown): string {
  return (element instanceof Element && element.getAttribute("data-poller")) || "Live log";
}

function runLog(): HTMLElement | null {
  return document.getElementById("run-log");
}

function logOf(element: unknown): HTMLElement | null {
  return element instanceof Element ? element.closest<HTMLElement>("[role=log]") : null;
}

document.addEventListener("htmx:config:request", (event) => {
  const ctx = event.detail.ctx;
  if (!isPoller(ctx.sourceElement)) return;
  // Nobody is looking, a dialog or an "about" note in the region is open (the swap would
  // close it), an action in the region is running (the swap would drop its busy button and
  // note), the keyboard is in it, or the reader paused the log: skip this turn, the next
  // tick polls. The poller's own htmx-request class is on the region, not in it.
  const region = ctx.sourceElement;
  const paused = region.closest("[data-paused]") !== null;
  const inUse = region.querySelector("dialog[open], [popover]:popover-open, .htmx-request") !== null;
  if (document.hidden || paused || inUse || keyboardIn(region)) {
    event.preventDefault();
    return;
  }
  ctx.request.headers[POLL_HEADER] = "1";
});

function pollFailed(message: string): void {
  const box = clientErrorBox();
  if (box && !box.hidden && pollErrorShown) {
    return; // already showing; setting it again would re-announce it
  }
  showClientError(message);
  pollErrorShown = true;
}

const initialLog = runLog();
if (initialLog) {
  initialLog.scrollTop = initialLog.scrollHeight; // the newest lines, or the outcome
}

// Rows selected in a polled table (data-select) stay selected across its swaps.
let selectedRows: string[] = [];

document.addEventListener("htmx:before:swap", (event) => {
  const target = event.detail.ctx.target;
  if (target instanceof Element && target.hasAttribute("data-poller")) {
    selectedRows = [...target.querySelectorAll<HTMLInputElement>("input[data-select]:checked")].map(
      (box) => box.value,
    );
  }
  if (isLogPoller(target)) {
    followed = logOf(target);
    followLog = !followed || followed.scrollHeight - followed.scrollTop - followed.clientHeight < 32;
  }
});

// RESPONSE ERRORS

document.addEventListener("htmx:response:error", (event) => {
  const ctx = event.detail.ctx;
  const status = ctx.response?.status ?? 0;
  if (status === 401) {
    // The session expired or was revoked. A full navigation shows the login form.
    ctx.swap = "none";
    window.location.assign(LOGIN_PATH);
    return;
  }
  if (isPoller(ctx.sourceElement)) {
    ctx.swap = "none";
    const reason = ctx.response?.headers.get("X-Drydock-Reason");
    pollFailed(
      reason
        ? `${pollerName(ctx.sourceElement)}: ${reason} Drydock keeps trying.`
        : `${pollerName(ctx.sourceElement)} updates failed (HTTP ${status}). Drydock keeps trying; reload the page if this persists.`,
    );
    return;
  }
  if (isRegion(ctx.target)) {
    ctx.swap = "none";
    regionFailed(ctx.target, `Could not load this section (HTTP ${status}). Reload the page.`);
    return;
  }
  if (isFieldRegion(ctx.target) && status !== 422) {
    ctx.swap = "none";
    if (status === 403 && ctx.text?.includes('action="/reauth"')) {
      showClientError("Drydock needs your password again before it does this. Confirm it, then try again here.", true);
    } else {
      showClientError(`The request failed (HTTP ${status}). Reload the page and try again.`);
    }
    return;
  }
  const contentType = ctx.response?.headers.get("content-type") ?? "";
  if (!contentType.startsWith("text/html")) {
    // Plain-text errors (413, 500) have no #main to select; keep the page as it is.
    ctx.swap = "none";
    showClientError(`The request failed (HTTP ${status}). Reload the page and try again.`);
  }
});

// NETWORK AND CLIENT ERRORS

document.addEventListener("htmx:error", (event) => {
  const source = event.detail.ctx?.sourceElement;
  if (isPoller(source)) {
    pollFailed(`${pollerName(source)} updates failed. Check the connection; drydock keeps trying.`);
    return;
  }
  const target = event.detail.ctx?.target;
  if (isRegion(target)) {
    regionFailed(target, "Could not load this section. Check the connection and reload the page.");
    return;
  }
  showClientError("The request could not be completed. Check the connection and try again.");
});

document.addEventListener("htmx:security:strip", () => {
  showClientError("An element on this page was blocked by the content security policy.");
});

document.addEventListener("htmx:before:request", (event) => {
  if (!isPoller(event.detail.ctx.sourceElement)) {
    hideClientError();
    pollErrorShown = false;
  }
});

// BUSY BUTTONS
//
// htmx marks the form that sends a request (or its hx-indicator), not the button that was
// clicked. A button outside its form (form="...", as the containers table's row actions
// and confirm dialogs are) then shows nothing while Docker works, which can take a stop
// timeout or more. Mark the clicked button (its spinner shows, and it cannot be clicked
// again) and its dialog (its "Working on it" note shows) until the request ends; a swap
// of #main usually replaces both before that.

document.addEventListener("htmx:before:request", (event) => {
  const button = event.detail.ctx.request?.submitter;
  if (!(button instanceof HTMLButtonElement)) return;
  button.classList.add("htmx-request");
  button.disabled = true;
  button.closest("dialog")?.setAttribute("data-busy", "");
});

document.addEventListener("htmx:finally:request", (event) => {
  const button = event.detail.ctx.request?.submitter;
  if (!(button instanceof HTMLButtonElement)) return;
  button.classList.remove("htmx-request");
  button.disabled = false;
  button.closest("dialog")?.removeAttribute("data-busy");
});

// CONFIRMING A TAG
//
// A Switch tag form asks first (hx-confirm); its question names the tag typed in, where
// it says {tag}.

document.addEventListener("htmx:confirm", (event) => {
  // hx-confirm's text: htmx keeps it on the context, which its types leave out.
  const ctx = event.detail.ctx as typeof event.detail.ctx & { confirm?: unknown };
  const field = ctx.sourceElement?.querySelector?.('input[name="tag"]');
  if (typeof ctx.confirm === "string" && field instanceof HTMLInputElement) {
    ctx.confirm = ctx.confirm.replaceAll("{tag}", field.value.trim());
  }
});

// MENUS
//
// The header's dropdowns are <details data-menu> elements: they open without script, and
// this closes an open one when a click lands outside it.

document.addEventListener("click", (event) => {
  for (const menu of document.querySelectorAll<HTMLDetailsElement>("details[data-menu][open]")) {
    if (!(event.target instanceof Node) || !menu.contains(event.target)) menu.open = false;
  }
});

// NOTIFICATIONS
//
// Opening the bell marks what it knows of as read. The dots stay while it is open, so what
// is new can still be told, and go when it closes. If it fails, the count and the "Mark all
// read" button (which works without script) stay.

async function markFeedRead(bell: HTMLDetailsElement): Promise<void> {
  const form = bell.querySelector<HTMLFormElement>("form[action='/feed/read']");
  if (!form || form.dataset.sent) return; // nothing unread, or under way
  form.dataset.sent = "1";
  const body = new URLSearchParams();
  for (const [name, value] of new FormData(form)) if (typeof value === "string") body.append(name, value);
  try {
    // As htmx asks: 204 when it worked, 401 once the session ended (else both redirect).
    const response = await fetch(form.action, { method: "POST", body, headers: { "HX-Request": "true" } });
    if (response.status !== 204) throw new Error(`HTTP ${response.status}`);
  } catch {
    delete form.dataset.sent; // the next opening tries again
    return;
  }
  form.remove();
  bell.querySelector("[data-unread-count]")?.remove();
  bell.querySelector("summary")?.setAttribute("aria-label", "Notifications");
  bell.dataset.read = "1";
  if (!bell.open) clearUnreadDots(bell);
}

function clearUnreadDots(bell: HTMLDetailsElement): void {
  for (const dot of bell.querySelectorAll("[data-unread]")) dot.remove();
}

// toggle does not bubble: listen in the capture phase.
document.addEventListener(
  "toggle",
  (event) => {
    const bell = event.target;
    if (!(bell instanceof HTMLDetailsElement) || bell.id !== "bell") return;
    if (bell.open) void markFeedRead(bell);
    else if (bell.dataset.read) clearUnreadDots(bell);
  },
  true,
);

// NAVIGATION GROUPS
//
// The sidebar's groups (details[data-nav-group]) stay folded or open as they were left, in
// this browser. A convenience only: storage may be unavailable.

const NAV_KEY = "drydock.nav.closed";

function navGroups(): HTMLDetailsElement[] {
  return [...document.querySelectorAll<HTMLDetailsElement>("details[data-nav-group]")];
}

function restoreNavGroups(): void {
  try {
    const closed = localStorage.getItem(NAV_KEY)?.split(",");
    if (!closed) return; // never folded
    for (const group of navGroups()) group.open = !closed.includes(group.dataset.navGroup ?? "");
  } catch {
    // storage blocked
  }
}

// toggle does not bubble: listen in the capture phase.
document.addEventListener(
  "toggle",
  (event) => {
    if (!(event.target instanceof HTMLDetailsElement) || !event.target.hasAttribute("data-nav-group")) return;
    const closed = navGroups().filter((group) => !group.open);
    try {
      localStorage.setItem(NAV_KEY, closed.map((group) => group.dataset.navGroup).join(","));
    } catch {
      // storage blocked
    }
  },
  true,
);

// GO TO (CTRL+K)
//
// The palette lists the sidebar's links whose name or group holds every word typed, then a
// search of the containers for the text. Enter opens the first; the arrow keys move
// between them. Entries are made from text nodes, never markup.

function palette(): HTMLDialogElement | null {
  return document.querySelector<HTMLDialogElement>("dialog#palette");
}

function paletteEntry(href: string, label: string, hint: string): HTMLLIElement {
  const link = document.createElement("a");
  link.href = href;
  link.append(label);
  if (hint) {
    const note = document.createElement("span");
    note.className = "ml-auto text-xs opacity-60";
    note.append(hint);
    link.append(note);
  }
  const item = document.createElement("li");
  item.append(link);
  return item;
}

function fillPalette(): void {
  const typed = palette()?.querySelector<HTMLInputElement>("[data-palette-search]")?.value.trim() ?? "";
  const words = typed.toLowerCase().split(/\s+/);
  const entries: HTMLLIElement[] = [];
  for (const link of document.querySelectorAll<HTMLAnchorElement>("nav[aria-label=Main] a")) {
    const label = link.textContent ?? "";
    const group = link.closest<HTMLElement>("[data-nav-group]")?.dataset.navGroup ?? "";
    const text = `${group} ${label}`.toLowerCase();
    if (words.every((word) => text.includes(word))) entries.push(paletteEntry(link.href, label, group));
  }
  if (typed) {
    entries.push(paletteEntry(`/containers?q=${encodeURIComponent(typed)}`, `Search containers for \u201c${typed}\u201d`, ""));
  }
  palette()?.querySelector("[data-palette-list]")?.replaceChildren(...entries);
}

document.addEventListener("keydown", (event) => {
  const dialog = palette();
  if (!dialog) return;
  if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "k") {
    event.preventDefault();
    if (dialog.open) dialog.close();
    else if (!document.querySelector("dialog[open]")) dialog.showModal();
    return;
  }
  if (!dialog.open || event.isComposing) return;
  const links = [...dialog.querySelectorAll<HTMLAnchorElement>("[data-palette-list] a")];
  const search = dialog.querySelector<HTMLInputElement>("[data-palette-search]");
  if (event.key === "Enter" && event.target === search) {
    event.preventDefault();
    links[0]?.click();
  } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    const stops = [search, ...links];
    const at = stops.findIndex((stop) => stop === document.activeElement);
    stops[(at + (event.key === "ArrowDown" ? 1 : -1) + stops.length) % stops.length]?.focus();
  }
});

document.addEventListener("input", (event) => {
  if (event.target instanceof HTMLInputElement && event.target.hasAttribute("data-palette-search")) fillPalette();
});

// However it was opened, it starts empty, with every page listed. The drawer that holds its
// button on a small screen closes.
document.addEventListener(
  "toggle",
  (event) => {
    if (event.target !== palette() || !palette()?.open) return;
    const search = palette()?.querySelector<HTMLInputElement>("[data-palette-search]");
    if (search) search.value = "";
    fillPalette();
    const drawer = document.getElementById("nav-drawer");
    if (drawer?.matches(":popover-open")) drawer.hidePopover();
  },
  true,
);

// TOASTS
//
// A toast (data-toast, such as the settings page's after a save) floats over the page's
// corner. One that reports success (data-toast="auto") goes away by itself after a few
// seconds, but not while it holds focus or the pointer; an error stays until its Dismiss
// button (data-toast-close) is pressed, which hands focus to the page's heading.

const TOAST_MS = 6000;

function fadeLater(toast: HTMLElement): void {
  window.setTimeout(() => {
    if (toast.matches(":hover, :focus-within")) fadeLater(toast);
    else toast.remove();
  }, TOAST_MS);
}

function armToasts(): void {
  for (const toast of document.querySelectorAll<HTMLElement>('[data-toast="auto"]')) {
    fadeLater(toast);
  }
}

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element) || !event.target.closest("[data-toast-close]")) return;
  event.target.closest("[data-toast]")?.remove();
  const heading = document.querySelector<HTMLElement>("#main h1");
  if (heading) {
    heading.tabIndex = -1;
    heading.focus();
  }
});

// A table row's actions are a popover menu (ul.menu[popover]). Opening a modal from it does
// not close it, so picking any item does; the item's own action (a dialog, a submit) runs
// after this listener all the same.

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element) || !event.target.closest("button")) return;
  event.target.closest<HTMLElement>("ul.menu[popover]:popover-open")?.hidePopover();
});

// SELECT ALL
//
// The containers table's header checkbox (data-select-all) checks or clears every row's
// (data-select).

document.addEventListener("change", (event) => {
  const all = event.target;
  if (!(all instanceof HTMLInputElement) || !all.hasAttribute("data-select-all")) return;
  for (const box of document.querySelectorAll<HTMLInputElement>("input[data-select]")) {
    box.checked = all.checked;
  }
});

// THE CONTAINERS PAGE'S HOST
//
// The host picker (data-remember-host, on the containers, stacks, images and logs pages)
// remembers the last host chosen, and the menu's links to those pages open that host. A
// convenience only: storage may be unavailable, and the server falls back to its own
// choice for a host that no longer exists.

const HOST_KEY = "drydock.containers.host";

document.addEventListener("change", (event) => {
  const picker = event.target;
  if (!(picker instanceof HTMLSelectElement) || !picker.hasAttribute("data-remember-host")) return;
  try {
    localStorage.setItem(HOST_KEY, picker.value);
  } catch {
    // storage blocked
  }
});

function restoreHostLinks(): void {
  try {
    const saved = localStorage.getItem(HOST_KEY);
    for (const path of ["/containers", "/stacks", "/images", "/logs"]) {
      const link = document.querySelector<HTMLAnchorElement>(`nav a[href="${path}"]`);
      if (saved && link) link.href = `${path}?host=${encodeURIComponent(saved)}`;
    }
  } catch {
    // storage blocked
  }
}

// THE LOGS PAGE
//
// Everything here works on what was read; nothing is read again. Pause stops the logs'
// polls (each poller keeps its place, so nothing is missed), Clear empties the view only.
// The options set data attributes on #log-view that the logs restyle by (timestamps, line
// wrap, text size). Search marks matches in the lines shown, new ones included, by
// rebuilding each line's text from text nodes (never markup). Copy takes the lines as
// shown. The filter box hides containers whose name lacks its text. A star marks a
// favourite, kept per host in this browser and listed first; like the host, a
// convenience only.

const FAVOURITES_KEY = "drydock.logs.favourites";

function favourites(): Record<string, string[]> {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(FAVOURITES_KEY) ?? "{}");
    return saved && typeof saved === "object" && !Array.isArray(saved) ? (saved as Record<string, string[]>) : {};
  } catch {
    return {};
  }
}

function starredOn(host: string): string[] {
  const names = favourites()[host];
  return Array.isArray(names) ? names.filter((n) => typeof n === "string") : [];
}

function showFavourites(): void {
  const list = document.querySelector<HTMLElement>("[data-favourites]");
  if (!list) return;
  const names = starredOn(list.dataset.favourites ?? "");
  const items = [...list.querySelectorAll<HTMLElement>("li[data-name]")];
  for (const item of items) {
    item.querySelector("[data-star]")?.setAttribute("aria-pressed", String(names.includes(item.dataset.name ?? "")));
  }
  // Starred first, each group in the server's order (by name).
  const rank = (item: HTMLElement) =>
    (names.includes(item.dataset.name ?? "") ? 0 : 1e6) + Number(item.dataset.order ?? 0);
  list.append(...items.sort((a, b) => rank(a) - rank(b)));
}

function logView(): HTMLElement | null {
  return document.getElementById("log-view");
}

function searchText(): string {
  return document.querySelector<HTMLInputElement>("[data-log-search]")?.value.trim().toLowerCase() ?? "";
}

function markLine(line: Element, query: string): boolean {
  const span = line.querySelector<HTMLElement>("[data-text]");
  if (!span) return false;
  const text = span.textContent ?? "";
  const lower = text.toLowerCase();
  if (!query || !lower.includes(query)) {
    if (span.childElementCount) span.textContent = text;
    return false;
  }
  const parts: Node[] = [];
  let at = 0;
  for (let found = lower.indexOf(query); found !== -1; found = lower.indexOf(query, at)) {
    parts.push(document.createTextNode(text.slice(at, found)));
    const mark = document.createElement("mark");
    mark.textContent = text.slice(found, found + query.length);
    parts.push(mark);
    at = found + query.length;
  }
  parts.push(document.createTextNode(text.slice(at)));
  span.replaceChildren(...parts);
  return true;
}

// Each line is marked once for the search shown (data-marked), so a poll marks only the
// lines it brought.
function markLines(lines: Iterable<Element>): void {
  const query = searchText();
  for (const line of lines) {
    markLine(line, query);
    line.setAttribute("data-marked", "");
  }
}

function countMatches(): void {
  const query = searchText();
  const view = logView();
  const count = document.querySelector<HTMLElement>("[data-log-matches]");
  if (!view || !count) return;
  const matching = query ? view.querySelectorAll("[data-line] mark").length : 0;
  count.textContent = query ? `${matching} match${matching === 1 ? "" : "es"}` : "";
}

document.addEventListener("click", (event) => {
  if (!(event.target instanceof Element)) return;
  const view = logView();
  const pause = event.target.closest<HTMLButtonElement>("[data-log-pause]");
  if (pause && view) {
    const paused = !view.hasAttribute("data-paused");
    view.toggleAttribute("data-paused", paused);
    pause.setAttribute("aria-pressed", String(paused));
    pause.textContent = paused ? "Resume" : "Pause";
    return;
  }
  if (event.target.closest("[data-log-clear]") && view) {
    for (const line of view.querySelectorAll("[data-line]")) line.remove();
    countMatches();
    return;
  }
  if (event.target.closest("[data-log-copy]") && view) {
    const text = [...view.querySelectorAll<HTMLElement>("[data-line]")].map((line) => line.innerText).join("\n");
    const refused = () => showClientError("Copying needs HTTPS. Select the lines and copy them instead.");
    // The clipboard needs HTTPS (or localhost); plain HTTP leaves selecting by hand.
    if (!window.isSecureContext || !navigator.clipboard) {
      refused();
    } else {
      navigator.clipboard.writeText(text).then(() => hideClientError(), refused);
    }
    return;
  }
  const star = event.target.closest<HTMLButtonElement>("[data-star]");
  const host = star?.closest<HTMLElement>("[data-favourites]")?.dataset.favourites;
  const name = star?.closest<HTMLElement>("li[data-name]")?.dataset.name;
  if (!star || !host || name === undefined) return;
  const names = starredOn(host).filter((n) => n !== name);
  if (star.getAttribute("aria-pressed") !== "true") names.push(name);
  const saved = favourites();
  saved[host] = names;
  try {
    localStorage.setItem(FAVOURITES_KEY, JSON.stringify(saved));
  } catch {
    // storage blocked: the star shows until the page changes
  }
  star.setAttribute("aria-pressed", String(names.includes(name)));
  showFavourites();
});

document.addEventListener("change", (event) => {
  const field = event.target;
  const view = logView();
  if (!view || !(field instanceof HTMLElement)) return;
  if (field instanceof HTMLInputElement && field.dataset.logOption) {
    view.toggleAttribute(`data-${field.dataset.logOption}`, !field.checked);
  } else if (field instanceof HTMLSelectElement && field.hasAttribute("data-log-size")) {
    view.dataset.size = field.value;
  }
});

document.addEventListener("input", (event) => {
  const box = event.target;
  if (box instanceof HTMLInputElement && box.hasAttribute("data-log-search")) {
    markLines(logView()?.querySelectorAll("[data-line]") ?? []);
    countMatches();
    return;
  }
  if (!(box instanceof HTMLInputElement) || !box.hasAttribute("data-log-filter")) return;
  const text = box.value.trim().toLowerCase();
  for (const item of document.querySelectorAll<HTMLElement>("[data-favourites] li[data-name]")) {
    item.hidden = !(item.dataset.name ?? "").toLowerCase().includes(text);
  }
});

// The container list folds away (details[data-remember-open]) and stays as it was left
// when the page changes, in this browser. A convenience only: storage may be unavailable.

const LIST_OPEN_KEY = "drydock.logs.list-open";

function restoreList(): void {
  const list = document.querySelector<HTMLDetailsElement>("details[data-remember-open]");
  try {
    if (list && localStorage.getItem(LIST_OPEN_KEY) === "0") list.open = false;
  } catch {
    // storage blocked
  }
}

// toggle does not bubble: listen in the capture phase.
document.addEventListener(
  "toggle",
  (event) => {
    const list = event.target;
    if (!(list instanceof HTMLDetailsElement) || !list.hasAttribute("data-remember-open")) return;
    try {
      localStorage.setItem(LIST_OPEN_KEY, list.open ? "1" : "0");
    } catch {
      // storage blocked
    }
  },
  true,
);

// WHAT THIS BROWSER REMEMBERS
//
// Applied at load and to each new #main, or to the whole <body>, which htmx swaps on Back
// and Forward. Before the settle, not after the swap: a <details> that arrives open fires
// toggle in between, and the listeners above would save that as the reader's choice.

function restoreChoices(): void {
  restoreNavGroups();
  restoreHostLinks();
  showFavourites();
  restoreList();
}

restoreChoices();
document.addEventListener("htmx:before:settle", (event) => {
  const target = event.target;
  if (target === document.body || (target instanceof HTMLElement && target.id === "main")) restoreChoices();
});

armToasts();
document.addEventListener("htmx:after:swap", (event) => {
  const target = event.detail.ctx?.target;
  if (target instanceof HTMLElement && target.id === "main") armToasts();
});


// FOCUS AFTER A SWAP OF #MAIN
//
// hx-disable disables the focused submit button, so focus falls to <body>. Move it to the
// swapped-in alert, or else to the result of the action (data-focus-result), so keyboard
// and screen-reader users land on what the submit produced. Pages with an autofocus field
// (the re-auth form) are left to htmx, which focuses it. Swaps inside #main, such as the
// inventory loading, never move focus.

document.addEventListener("htmx:after:swap", (event) => {
  const target = event.detail.ctx.target;
  if (isPoller(target)) {
    if (isLogPoller(target) && followed) {
      if (searchText()) markLines(followed.querySelectorAll("[data-line]:not([data-marked])"));
      const max = Number(followed.dataset.maxLines);
      const lines = followed.querySelectorAll("[data-line]");
      for (let i = 0; max > 0 && i < lines.length - max; i++) lines[i]?.remove();
      if (searchText()) countMatches(); // after the oldest lines went
      if (followLog) followed.scrollTop = followed.scrollHeight;
      followed = null;
    }
    for (const box of document.querySelectorAll<HTMLInputElement>("input[data-select]")) {
      if (selectedRows.includes(box.value)) box.checked = true;
    }
    selectedRows = [];
    if (pollErrorShown) {
      hideClientError(); // the poll works again
      pollErrorShown = false;
    }
    return;
  }
  if (isRegion(target)) {
    target.setAttribute("aria-busy", "false");
    return;
  }
  if (isFieldRegion(target)) {
    // outerHTML: the target is detached, its replacement has the same id.
    const result = document
      .getElementById(target.id)
      ?.querySelector<HTMLElement>("[role=alert], [data-focus-result]");
    if (result) {
      result.tabIndex = -1;
      result.focus();
    }
    return;
  }
  if (!(target instanceof HTMLElement) || target.id !== "main") {
    return;
  }
  const main = document.getElementById("main");
  if (!main || main.querySelector("[autofocus]")) {
    return;
  }
  const landing =
    main.querySelector<HTMLElement>("[role=alert]") ??
    main.querySelector<HTMLElement>("[data-focus-result]");
  if (landing) {
    landing.tabIndex = -1;
    landing.focus();
  }
});

// BACK/FORWARD CACHE
//
// After HX-Redirect, htmx 4 keeps request indicators (keepIndicators), so a page restored
// from the back/forward cache would show disabled, spinning submit buttons. Reload it.

window.addEventListener("pageshow", (event) => {
  if (event.persisted) {
    window.location.reload();
  }
});
