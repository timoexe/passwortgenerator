'use strict';

// No dependencies, network requests or persistent application storage.
const LIMIT = 250;
const FIELD_LIMIT = 256;
const MIN_LENGTH = 1;
const MIN_BITS = 60;
const REVEAL_MS = 30_000;
const IDLE_MS = 5 * 60_000;
const weakList = new Set(['password', '123456', 'qwerty', 'admin', 'letmein']);
const ruleDefs = [
  { id: 'rL', pool: 'lower', bit: 1, label: 'Kleinbuchstaben', sources: ['lower'] },
  { id: 'rU', pool: 'upper', bit: 2, label: 'Großbuchstaben', sources: ['upper'] },
  { id: 'rN', pool: 'num', bit: 4, label: 'Zahlen', sources: ['numbers'] },
  { id: 'rS', pool: 'sym', bit: 8, label: 'Sonderzeichen', sources: ['symN', 'symO'] }
];

class SettingsError extends Error {
  constructor(message, field) { super(message); this.field = field; }
}
function fail(message, field) { throw new SettingsError(message, field); }
function isAllowedSymbol(char) {
  return typeof char === 'string' && char.length === 1 && /^[\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]$/.test(char);
}
function validateSettings(raw) {
  const { len, count, unique, edge } = raw;
  const enforceEntropy = raw.enforceEntropy !== false;
  const min = MIN_LENGTH;
  if (!Number.isInteger(len) || len < min || len > LIMIT) fail(`Länge: Bitte gib eine ganze Zahl zwischen ${min} und ${LIMIT} ein.`, 'pwLength');
  if (!Number.isInteger(count) || count < 1 || count > LIMIT) fail('Anzahl: Bitte gib eine ganze Zahl zwischen 1 und 250 ein.', 'pwCount');
  for (const id of ['symNChars', 'symOChars', 'blacklist']) {
    if (typeof raw[id] !== 'string' || raw[id].length > FIELD_LIMIT) fail('Maximal 256 Zeichen pro Eingabefeld.', id);
  }
  for (const [toggle, id] of [['symN', 'symNChars'], ['symO', 'symOChars']]) {
    if (raw[toggle] && ![...raw[id]].every(isAllowedSymbol)) fail('Nur sichtbare ASCII-Sonderzeichen sind erlaubt; keine Buchstaben, Zahlen, Leer- oder Unicode-Zeichen.', id);
  }
  if (!/^[\x21-\x7E]*$/.test(raw.blacklist) || [...raw.blacklist].some(c => c.charCodeAt(0) < 33 || c.charCodeAt(0) > 126)) fail('Der Ausschluss darf nur sichtbare ASCII-Zeichen enthalten.', 'blacklist');
  const banned = new Set([...raw.blacklist, ...(raw.antiConfuse ? 'lI0O' : '')]);
  const clean = chars => [...new Set([...chars].filter(c => !banned.has(c)))];
  const pools = {
    lower: clean(raw.lower ? 'abcdefghijklmnopqrstuvwxyz' : ''),
    upper: clean(raw.upper ? 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' : ''),
    num: clean(raw.numbers ? '0123456789' : ''),
    sym: clean((raw.symN ? raw.symNChars : '') + (raw.symO ? raw.symOChars : ''))
  };
  let required = 0;
  for (const rule of ruleDefs) {
    if (!raw[rule.id]) continue;
    if (!pools[rule.pool].length) fail(`Die Regel für ${rule.label} kann nicht erfüllt werden. Aktiviere die Zeichengruppe oder ändere den Ausschluss.`, rule.id);
    required |= rule.bit;
  }
  const chars = new Map();
  for (const rule of ruleDefs) {
    for (const char of pools[rule.pool]) chars.set(char, rule.bit);
  }
  if (!chars.size) fail('Es sind keine Zeichen verfügbar. Wähle mindestens eine Zeichengruppe oder ändere den Ausschluss.', 'lower');
  if (edge && !pools.lower.length && !pools.upper.length) fail('Für den Anfang und das Ende muss mindestens ein Buchstabe verfügbar sein.', 'rEdge');
  return { len, count, chars, required, edge, enforceEntropy, unique };
}

// Count all valid strings exactly with dynamic programming. Each state describes
// a position and the rules that still need to be satisfied. The edge rule is
// incorporated before drawing any characters; nothing is overwritten afterwards.
function makeGenerator({ len, chars, required, edge }) {
  function groupCharacters(lettersOnly) {
    const groups = new Map();
    for (const [char, mask] of chars) {
      if (lettersOnly && !(mask & 3)) continue;
      const relevant = mask & required;
      if (!groups.has(relevant)) groups.set(relevant, []);
      groups.get(relevant).push(char);
    }
    return [...groups].map(([mask, values]) => ({ mask, values, size: BigInt(values.length) }));
  }
  const allGroups = groupCharacters(false);
  const letterGroups = groupCharacters(true);
  const options = Array.from({ length: len }, (_, pos) => edge && (pos === 0 || pos === len - 1) ? letterGroups : allGroups);
  const dp = Array.from({ length: len + 1 }, () => Array(16).fill(0n));
  dp[len][0] = 1n;
  for (let pos = len - 1; pos >= 0; pos--) {
    for (let missing = 0; missing < 16; missing++) {
      for (const group of options[pos]) {
        dp[pos][missing] += group.size * dp[pos + 1][missing & ~group.mask];
      }
    }
  }
  const total = dp[0][required];
  function fromRank(rank) {
    if (typeof rank !== 'bigint' || rank < 0n || rank >= total) throw new RangeError('Ungültiger Rang');
    let missing = required;
    const password = [];
    for (let pos = 0; pos < len; pos++) {
      for (const group of options[pos]) {
        const remaining = missing & ~group.mask;
        const suffixes = dp[pos + 1][remaining];
        const block = group.size * suffixes;
        if (rank >= block) { rank -= block; continue; }
        password.push(group.values[Number(rank / suffixes)]);
        rank %= suffixes;
        missing = remaining;
        break;
      }
    }
    return password.join('');
  }
  return { total, fromRank, draw() { return fromRank(secureRandomBelow(total)); } };
}

// Rejection sampling on arbitrary-size integers using the browser's CSPRNG.
// This produces an unbiased rank in [0, max), without modulo bias.
function secureRandomBelow(max, random = globalThis.crypto) {
  if (max <= 0n) throw new RangeError('Ungültiger Zufallsbereich');
  if (max === 1n) return 0n;
  const bits = (max - 1n).toString(2).length;
  const bytes = new Uint8Array(Math.ceil(bits / 8));
  const mask = 255 >>> (bytes.length * 8 - bits);
  let value;
  do {
    random.getRandomValues(bytes);
    bytes[0] &= mask;
    value = 0n;
    for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  } while (value >= max);
  bytes.fill(0);
  return value;
}

function entropy(total) {
  if (total <= 0n) throw new RangeError('Leerer Suchraum');
  // Avoid converting large integers directly to Number (would overflow).
  const binary = total.toString(2);
  const head = binary.slice(0, 52);
  return binary.length - head.length + Math.log2(parseInt(head, 2));
}
function strength(bits) {
  if (bits < 40) return 1;
  if (bits < 60) return 2;
  if (bits < 80) return 3;
  if (bits < 112) return 4;
  return 5;
}
function hasWeakPattern(pw) {
  return weakList.has(pw.toLowerCase()) || /(.)(?:\1){4,}/u.test(pw);
}

// Sample ranks without replacement via a sparse Fisher-Yates shuffle.
// This is bounded by the requested count; there is no duplicate-retry loop.
function* distinctRanks(total, count, below = secureRandomBelow) {
  if (!Number.isInteger(count) || count < 1 || BigInt(count) > total) throw new RangeError('Zu wenige unterschiedliche Passwörter');
  const swaps = new Map();
  let remaining = total;
  for (let i = 0; i < count; i++) {
    const index = below(remaining);
    const last = remaining - 1n;
    const selected = swaps.get(index) ?? index;
    if (index !== last) swaps.set(index, swaps.get(last) ?? last);
    swaps.delete(last);
    remaining--;
    yield selected;
  }
}
function evaluate(settings, total) {
  if (!total) fail('Die gewählte Länge reicht für diese Kombination aus Regeln und Zeichenvorrat nicht aus. Erhöhe die Länge oder lockere eine Regel.', 'pwLength');
  if (total < 2n) fail('Nur ein einziges Passwort ist möglich. Erhöhe den Zeichenvorrat oder lockere die Regeln.', 'pwLength');
  if (settings.unique && BigInt(settings.count) > total) fail('Es sind weniger unterschiedliche Passwörter möglich als angefordert.', 'pwCount');
  const effective = settings.unique ? total - BigInt(settings.count) + 1n : total;
  // Use exact integer comparisons for policy decisions; the log is just display.
  const weak = effective < (1n << BigInt(MIN_BITS));
  if (weak && settings.enforceEntropy !== false) fail('Die gewählten Einstellungen erreichen keine 60 Bit Entropie. Erhöhe Länge oder Zeichenvorrat. Für kurze PINs oder Codes kannst du den Haken bei „Mindestens 60 Bit Entropie“ entfernen.', 'minEntropy');
  return { bits: entropy(effective), weak };
}
function trustedEnvironment(secure, topLevel, random) {
  return secure === true && topLevel === true && typeof random?.getRandomValues === 'function';
}

function init() {
  const $ = id => document.getElementById(id);
  const form = $('settings'), out = $('out'), formError = $('form-error');
  const status = $('status'), clearButton = $('clear-results');
  const generateButton = form.querySelector('button[type="submit"]');
  const clipboardButton = $('clear-clipboard'), clipboardStatus = $('clipboard-status');
  const revealTimers = new Map(), copyTimers = new Map();
  let idleTimer, lastActivity = 0, lastMonotonic = 0, generation = 0;
  let clipboardBusy = false;
  const environmentOK = () => trustedEnvironment(window.isSecureContext, window.top === window.self, globalThis.crypto);
  const stylesOK = () => window.getComputedStyle(document.documentElement).getPropertyValue('--pw-style-ready').trim() === '1';
  const canWrite = () => typeof navigator.clipboard?.writeText === 'function';
  function setClipboardBusy(busy) {
    clipboardBusy = busy;
    clipboardButton.disabled = busy || !environmentOK() || !canWrite();
    for (const button of out.querySelectorAll('.copy-btn')) button.disabled = busy;
  }
  function announce(message) { status.textContent = message; }
  function showError(message, id) {
    formError.textContent = message;
    formError.hidden = false;
    if (id) { const field = $(id); field.setAttribute('aria-invalid', 'true'); field.focus(); }
  }
  function clearError() {
    formError.hidden = true;
    formError.textContent = '';
    for (const field of form.querySelectorAll('[aria-invalid]')) field.removeAttribute('aria-invalid');
  }
  function setReveal(row, visible) {
    clearTimeout(revealTimers.get(row)); revealTimers.delete(row);
    const hide = $('hidePasswords').checked;
    // The global checkbox is authoritative: clear text whenever it is off.
    visible = !hide || visible;
    const input = row.querySelector('.password-value'), button = row.querySelector('.reveal-btn');
    input.type = visible ? 'text' : 'password';
    button.hidden = !hide;
    button.textContent = visible ? 'Verbergen' : 'Anzeigen';
    button.setAttribute('aria-expanded', String(visible));
    if (visible && hide) revealTimers.set(row, setTimeout(() => {
      if (row.isConnected) setReveal(row, false);
      else revealTimers.delete(row);
    }, REVEAL_MS));
  }
  function hideAll() {
    if ($('hidePasswords').checked) for (const row of out.querySelectorAll('.pw-item')) setReveal(row, false);
  }
  function syncVisibility() {
    checkIdle();
    const visible = !$('hidePasswords').checked;
    for (const row of out.querySelectorAll('.pw-item')) setReveal(row, visible);
    if (out.childElementCount) announce(visible ? 'Passwörter werden angezeigt.' : 'Passwörter sind verdeckt.');
  }
  function clearResults(message = 'Passwörter aus der Anzeige entfernt. Die Zwischenablage bleibt unverändert.') {
    generation++;
    clearTimeout(idleTimer); lastActivity = 0; lastMonotonic = 0;
    for (const timer of revealTimers.values()) clearTimeout(timer);
    for (const timer of copyTimers.values()) clearTimeout(timer);
    revealTimers.clear(); copyTimers.clear();
    for (const field of out.querySelectorAll('.password-value')) field.value = '';
    out.replaceChildren();
    for (const id of ['results-scroll', 'results-body']) {
      const area = $(id);
      if (area) area.scrollTop = 0;
    }
    $('empty-state').hidden = false;
    $('entropy-note').hidden = true;
    $('weak-note').hidden = true; $('weak-note').textContent = '';
    clearButton.hidden = true;
    $('result-summary').textContent = 'Bereit zur Generierung';
    if (message) announce(message);
  }
  function inactiveFor() { return Math.max(Date.now() - lastActivity, performance.now() - lastMonotonic); }
  function checkIdle() {
    clearTimeout(idleTimer);
    if (!lastActivity) return;
    const remaining = IDLE_MS - inactiveFor();
    if (remaining <= 0) clearResults('Passwörter nach 5 Minuten Inaktivität aus der Anzeige entfernt.');
    else idleTimer = setTimeout(checkIdle, remaining);
  }
  function activity(event) {
    if (event && !event.isTrusted) return;
    if (!out.childElementCount || document.hidden) return;
    // Do not renew an already expired session after throttled background timers.
    if (lastActivity && inactiveFor() >= IDLE_MS) { checkIdle(); return; }
    lastActivity = Date.now(); lastMonotonic = performance.now(); checkIdle();
  }
  function readSettings() {
    const raw = { len: $('pwLength').valueAsNumber, count: $('pwCount').valueAsNumber, edge: $('rEdge').checked, enforceEntropy: $('minEntropy').checked };
    for (const id of ['lower','upper','numbers','symN','symO','antiConfuse','rL','rU','rN','rS','unique']) raw[id] = $(id).checked;
    for (const id of ['symNChars','symOChars','blacklist']) raw[id] = $(id).value;
    return validateSettings(raw);
  }
  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function render(index, pw, bits) {
    const weak = hasWeakPattern(pw), level = strength(bits);
    const descriptions = ['Sehr schwach', 'Schwach', 'Mittel', 'Stark', 'Sehr stark'];
    const row = element('div', 'pw-item'); row.setAttribute('role', 'listitem'); row.dataset.index = String(index);
    const meta = element('div', 'pw-meta');
    meta.append(element('span', 'pw-index', `Passwort ${index}`), element('span', 'pw-entropy', `≈ ${Math.round(bits)} Bit`));
    const input = element('input', 'password-value');
    const hide = $('hidePasswords').checked;
    const visible = !hide;
    input.id = `password-value-${index}`; input.type = visible ? 'text' : 'password'; input.readOnly = true; input.value = pw;
    input.spellcheck = false; input.autocomplete = 'off';
    input.setAttribute('autocapitalize', 'off'); input.setAttribute('autocorrect', 'off');
    input.setAttribute('aria-label', `Passwort ${index}`);
    const actions = element('div', 'pw-actions'), strengthInfo = element('div', `strength-info lvl-${level}`);
    const meter = element('div', 'meter'); meter.setAttribute('aria-hidden', 'true');
    for (let i = 1; i <= 5; i++) meter.appendChild(element('span', `meter-seg${i <= level ? ' filled' : ''}`));
    strengthInfo.append(meter, element('span', '', descriptions[level - 1]));
    const controls = element('div', 'pw-controls');
    const reveal = element('button', 'text-btn reveal-btn', visible ? 'Verbergen' : 'Anzeigen'); reveal.type = 'button'; reveal.hidden = !hide;
    reveal.setAttribute('aria-controls', input.id); reveal.setAttribute('aria-expanded', String(visible));
    const copy = element('button', 'copy-btn', 'Kopieren'); copy.type = 'button'; copy.disabled = clipboardBusy; copy.setAttribute('aria-label', `Passwort ${index} kopieren`);
    controls.append(reveal, copy); actions.append(strengthInfo, controls); row.append(meta, input, actions);
    if (weak) row.appendChild(element('p', 'pw-warning', 'Auffälliges Muster erkannt. Diese Warnung ist unabhängig von der berechneten Zufallsentropie.'));
    return row;
  }
  function generate() {
    clearError(); clearResults(''); clipboardStatus.textContent = '';
    if (!environmentOK()) { showError('Passwortgenerierung ist nur in einem sicheren Browserkontext und außerhalb eingebetteter Webseiten möglich.'); return; }
    if (!stylesOK()) { showError('Die Design-Datei konnte nicht geladen oder verifiziert werden. Bitte lade alle drei Dateien gemeinsam neu.'); return; }
    try {
      const settings = readSettings(), generator = makeGenerator(settings);
      const { bits, weak } = evaluate(settings, generator.total);
      const fragment = document.createDocumentFragment();
      const ranks = settings.unique ? distinctRanks(generator.total, settings.count) : null;
      for (let i = 1; i <= settings.count; i++) {
        fragment.appendChild(render(i, ranks ? generator.fromRank(ranks.next().value) : generator.draw(), bits));
      }
      out.replaceChildren(fragment);
      $('empty-state').hidden = true; $('entropy-note').hidden = false; clearButton.hidden = false;
      $('weak-note').hidden = !weak;
      $('weak-note').textContent = weak ? 'Hinweis: Weniger als 60 Bit Entropie. Kurze Codes und PINs sind leicht zu erraten; nicht als reguläres Kontopasswort verwenden.' : '';
      $('result-summary').textContent = `${settings.count === 1 ? '1 Passwort' : `${settings.count} Passwörter`} · ${settings.len} Zeichen je Passwort`;
      announce(`${settings.count === 1 ? 'Ein Passwort wurde' : `${settings.count} Passwörter wurden`} generiert.`);
      activity();
    } catch (error) {
      if (error instanceof SettingsError) showError(error.message, error.field);
      else showError('Die Passwörter konnten nicht erstellt werden. Bitte versuche es erneut oder verwende einen aktuellen Browser.');
    }
  }
  async function copyPassword(row, button) {
    checkIdle();
    if (!row.isConnected || !environmentOK() || clipboardBusy) return;
    const id = generation, input = row.querySelector('.password-value'), index = row.dataset.index;
    if (!input.value) return;
    setClipboardBusy(true);
    try {
      if (!canWrite()) throw new Error('Clipboard unavailable');
      // Read only at the user action; no persistent secondary password variable.
      await navigator.clipboard.writeText(input.value);
      if (id !== generation || !row.isConnected) return;
      button.textContent = 'Kopiert'; button.classList.add('copied');
      clipboardStatus.textContent = `Passwort ${index} wurde kopiert. Ein Zwischenablageverlauf kann es weiterhin speichern.`;
      clearTimeout(copyTimers.get(button));
      copyTimers.set(button, setTimeout(() => {
        button.textContent = 'Kopieren'; button.classList.remove('copied'); copyTimers.delete(button);
      }, 2000));
    } catch (_) {
      if (id !== generation || !row.isConnected) return;
      clipboardStatus.textContent = input.type === 'password'
        ? 'Automatisches Kopieren nicht möglich. Klicke auf Anzeigen und kopiere das Passwort manuell.'
        : 'Automatisches Kopieren nicht möglich. Markiere das Passwort und kopiere es manuell.';
    } finally { setClipboardBusy(false); }
  }
  async function overwriteClipboard() {
    if (!environmentOK() || !canWrite()) { clipboardStatus.textContent = 'Zwischenablage im Betriebssystem manuell leeren.'; return; }
    if (clipboardBusy) return;
    setClipboardBusy(true);
    try {
      await navigator.clipboard.writeText('');
      clipboardStatus.textContent = 'Aktueller Zwischenablageinhalt überschrieben. Ältere Verlaufseinträge werden dadurch nicht gelöscht.';
    } catch (_) { clipboardStatus.textContent = 'Überschreiben nicht möglich. Bitte im Betriebssystem leeren.'; }
    finally { setClipboardBusy(false); }
  }
  // A rule may enable its character source; disabling the last source removes
  // the rule. Turning a rule off does not forbid an otherwise allowed character.
  function syncRules(changedId) {
    for (const rule of ruleDefs) {
      if (changedId === rule.id && $(rule.id).checked && !rule.sources.some(id => $(id).checked)) {
        $(rule.sources[0]).checked = true;
      }
    }
    if (changedId === 'rEdge' && $('rEdge').checked && !$('lower').checked && !$('upper').checked) {
      $('lower').checked = true;
    }
    for (const rule of ruleDefs) {
      if (!rule.sources.some(id => $(id).checked)) $(rule.id).checked = false;
    }
    if (!$('lower').checked && !$('upper').checked) $('rEdge').checked = false;
  }
  const ruleControls = new Set(['rEdge', ...ruleDefs.flatMap(rule => [rule.id, ...rule.sources])]);
  for (const id of ruleControls) {
    $(id).addEventListener('change', () => syncRules(id));
  }
  syncRules();
  form.addEventListener('input', () => { if (environmentOK() && stylesOK()) clearError(); });
  $('hidePasswords').addEventListener('change', syncVisibility);
  $('minEntropy').addEventListener('change', () => { if (environmentOK() && stylesOK()) clearError(); });
  form.addEventListener('submit', event => { event.preventDefault(); generate(); });
  clearButton.addEventListener('click', () => { clearResults(); generateButton.focus(); });
  clipboardButton.addEventListener('click', event => { if (event.isTrusted) overwriteClipboard(); });
  out.addEventListener('click', event => {
    const button = event.target.closest('button'), row = button?.closest('.pw-item');
    if (!row || !event.isTrusted) return;
    checkIdle(); if (!row.isConnected) return;
    if (button.classList.contains('reveal-btn') && $('hidePasswords').checked) setReveal(row, row.querySelector('.password-value').type === 'password');
    else if (button.classList.contains('copy-btn')) copyPassword(row, button);
  });
  for (const name of ['pointerdown', 'keydown', 'input']) document.addEventListener(name, activity, { passive: true });
  document.addEventListener('visibilitychange', () => { hideAll(); checkIdle(); });
  window.addEventListener('blur', hideAll);
  window.addEventListener('pagehide', () => { clearResults(''); clipboardStatus.textContent = ''; });
  window.addEventListener('pageshow', event => {
    if (event.persisted) { clearResults(); $('minEntropy').checked = true; }
    // Do not restore a previous hidden-output state on a new page visit.
    $('hidePasswords').checked = false;
    syncRules();
    syncVisibility();
  });
  $('minEntropy').checked = true;
  $('hidePasswords').checked = false;
  $('startup-note').hidden = true;
  if (!environmentOK()) showError('Sicherer Browserkontext erforderlich. Öffne die Seite direkt über HTTPS oder einen lokalen Webserver (localhost).');
  else if (!stylesOK()) showError('Die Design-Datei konnte nicht geladen oder verifiziert werden. Die Generierung bleibt zur Sicherheit deaktiviert.');
  else { generateButton.disabled = false; clipboardButton.disabled = !canWrite(); }
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { makeGenerator, secureRandomBelow, entropy, strength, hasWeakPattern, isAllowedSymbol, validateSettings, evaluate, distinctRanks, trustedEnvironment, SettingsError };
} else if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
  else init();
}
