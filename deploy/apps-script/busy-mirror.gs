// attn busy mirror: copies busy times from an attn free/busy calendar feed
// into this Google account's primary calendar as private "Busy" events, so
// colleagues see you as busy. Only times come from attn: no titles, places or
// guests. Setup: docs/owner-setup.md, "Block work time from personal events".
//
// The script only touches events it created. It marks each one with a tag
// holding the feed's event id, and deletes a marked event once its block
// leaves the feed. Events it created before the current run window stay.

const FEED_PROPERTY = 'ATTN_FEED_URL'; // Project settings > Script properties
const TAG = 'attnBusy';
const TITLE = 'Busy';
const WINDOW_DAYS = 13; // the feed covers 14 days; stay inside it

// sync runs from the time trigger that install() creates.
function sync() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(10000)) return; // the previous run is still going
  try {
    syncNow_(new Date());
  } finally {
    lock.releaseLock();
  }
}

function syncNow_(now) {
  const want = parseFeed_(fetchFeed_());
  const end = new Date(now.getTime() + WINDOW_DAYS * 24 * 3600 * 1000);
  const cal = CalendarApp.getDefaultCalendar();
  const have = {};
  let removed = 0, added = 0;
  for (const ev of cal.getEvents(now, end)) {
    const id = ev.getTag(TAG);
    if (!id) continue; // not ours
    const block = want[id];
    if (block && !have[id] && ev.getStartTime().getTime() === block.start.getTime() &&
        ev.getEndTime().getTime() === block.end.getTime()) {
      have[id] = true;
      continue;
    }
    ev.deleteEvent(); // its block is gone, moved, or a duplicate
    removed++;
  }
  for (const id of Object.keys(want)) {
    const b = want[id];
    if (have[id] || b.end <= now || b.start >= end) continue;
    const ev = cal.createEvent(TITLE, b.start, b.end);
    ev.setTag(TAG, id);
    ev.setVisibility(CalendarApp.Visibility.PRIVATE);
    ev.removeAllReminders();
    added++;
  }
  console.log('attn busy mirror: %s added, %s removed, %s in feed', added, removed, Object.keys(want).length);
}

// fetchFeed_ returns the feed text. Errors never include the URL: it is the
// secret, and failed trigger runs are reported by email.
function fetchFeed_() {
  const url = PropertiesService.getScriptProperties().getProperty(FEED_PROPERTY);
  if (!url || !/^https:\/\/[^/]+\/busy\/attn_[A-Za-z0-9_-]+\/calendar\.ics$/.test(url)) {
    throw new Error('Set the script property ' + FEED_PROPERTY + ' to the calendar feed link from attn Sharing');
  }
  let res;
  try {
    res = UrlFetchApp.fetch(url, {muteHttpExceptions: true, followRedirects: false});
  } catch (e) {
    throw new Error('attn feed unreachable');
  }
  const code = res.getResponseCode();
  if (code !== 200) {
    // 404: the link was revoked or expired. 503: attn cannot read the
    // calendar right now. Either way, keep the copied blocks as they are.
    throw new Error('attn feed answered HTTP ' + code);
  }
  return res.getContentText();
}

// parseFeed_ reads the feed attn writes: UTC times, one VEVENT per block.
// It refuses anything else rather than guess, since a misread feed would
// delete copied blocks.
function parseFeed_(text) {
  const lines = text.replace(/\r\n/g, '\n').replace(/\n[ \t]/g, '').split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  if (lines[0] !== 'BEGIN:VCALENDAR' || lines[lines.length - 1] !== 'END:VCALENDAR') {
    throw new Error('attn feed is incomplete');
  }
  const unreadable = new Error('attn feed has an event this script cannot read');
  const out = {};
  let ev = null; // properties of the open VEVENT
  for (const line of lines.slice(1, -1)) {
    if (line === 'BEGIN:VEVENT') {
      if (ev) throw unreadable;
      ev = {};
    } else if (line === 'END:VEVENT') {
      if (!ev) throw unreadable;
      const start = utc_(ev.DTSTART || ''), end = utc_(ev.DTEND || '');
      if (!ev.UID || !start || !end || end <= start) throw unreadable;
      out[ev.UID] = {start: start, end: end};
      ev = null;
    } else if (/^(BEGIN|END):/.test(line)) {
      throw unreadable; // a nested or early-closed component
    } else if (ev) {
      const i = line.indexOf(':');
      if (i > 0) ev[line.slice(0, i)] = line.slice(i + 1).trim();
    }
  }
  if (ev) throw new Error('attn feed is incomplete');
  return out;
}

function utc_(v) {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(v);
  return m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6])) : null;
}

// install runs sync every 15 minutes. Run it once by hand; running it again
// replaces the trigger instead of adding a second one.
function install() {
  for (const t of ScriptApp.getProjectTriggers()) {
    if (t.getHandlerFunction() === 'sync') ScriptApp.deleteTrigger(t);
  }
  ScriptApp.newTrigger('sync').timeBased().everyMinutes(15).create();
  sync();
}

// uninstall stops the mirror and deletes every event it created, past ones
// included, within a year either side of today.
function uninstall() {
  for (const t of ScriptApp.getProjectTriggers()) {
    if (t.getHandlerFunction() === 'sync') ScriptApp.deleteTrigger(t);
  }
  const now = Date.now(), year = 365 * 24 * 3600 * 1000;
  const cal = CalendarApp.getDefaultCalendar();
  let removed = 0;
  for (const ev of cal.getEvents(new Date(now - year), new Date(now + year))) {
    if (ev.getTag(TAG)) {
      ev.deleteEvent();
      removed++;
    }
  }
  console.log('attn busy mirror: removed %s events', removed);
}
