'use strict';

const el = id => document.getElementById(id);
const offline = location.protocol === 'file:';
const invitation = offline ? '' : location.hash.slice(1);
if (!offline) history.replaceState(null, '', '/');
// A new invitation opened in this tab may be a fragment-only navigation.
window.onhashchange = () => { if (location.hash) location.reload(); };
const stage = el('stage'), screenBox = el('screen');
const picture = el('picture'), cursor = el('pointer'), slider = el('seek');
let state, key, stream, watchdog, loading, displayed, renderPending, replay;
const viewport = el('viewport'), shortcuts = el('shortcuts');
let pin = null, selected = 0, dragging = false, feedbackTimer;
let zoom = 1, panX = 0, panY = 0;
const contacts = new Map();
const shapes = [], buttons = [];

function post(path, token, signal, body) {
  return fetch(path, {
    method: 'POST', headers: {Authorization: 'Bearer ' + token},
    cache: 'no-store', credentials: 'omit', redirect: 'error', signal, body,
  });
}

function message(title, hint, code = '', retry = false) {
  el('message').textContent = title;
  el('hint').textContent = hint;
  el('code').textContent = code;
  el('code').hidden = !code;
  el('waiting').classList.toggle('busy', !retry && !code && Boolean(invitation));
  el('retry').hidden = !retry;
  el('waiting').hidden = false;
}

function clearPicture(keepRevision) {
  loading?.abort();
  loading = null;
  if (displayed != null && displayed === keepRevision) return;
  displayed = null;
  screenBox.hidden = true;
  picture.width = cursor.width = 0;
}

function end(title, hint) {
  stream?.abort();
  replay?.close();
  replay = null;
  clearTimeout(watchdog);
  key = null;
  resetView();
  message(title, hint, '', Boolean(invitation));
}

function resetView() {
  clearPicture();
  state = drawn = null;
  dragging = false;
  lastClock = null;
  contacts.clear();
  shortcuts.close();
  el('feedback').hidden = el('preview').hidden = viewport.hidden = el('tools').hidden = true;
  shapes.length = buttons.length = 0;
  el('screens').replaceChildren(el('follow'));
  el('screens').hidden = el('playback').hidden = el('expand').hidden = true;
  el('gap').hidden = true;
  controls(true);
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
}

async function connect() {
  if (!invitation) {
    message('Invitation required', 'Open the private link from the presenter.');
    return;
  }
  message('Connecting…', '');
  pin = null;
  selected = 0;
  resetZoom();
  const session = stream = new AbortController();
  try {
    const response = await post('/watch', invitation, session.signal);
    if (session.signal.aborted) return;
    if (!response.ok) {
      end('Unable to join', response.status === 429 ? 'The share is full.' : 'Check the private link with the presenter.');
      return;
    }
    const reader = response.body.getReader(), decoder = new TextDecoder();
    let partial = '';
    for (;;) {
      clearTimeout(watchdog);
      watchdog = setTimeout(() => end('Connection lost', 'Check your network and reconnect.'), 12000);
      const {value, done} = await reader.read();
      if (session.signal.aborted) return;
      if (done) break;
      const lines = (partial + decoder.decode(value, {stream:true})).split('\n');
      partial = lines.pop();
      for (const line of lines) if (line) receive(JSON.parse(line));
    }
    end('Viewing ended', 'The request expired, access was closed, or the share ended.');
  } catch {
    if (!session.signal.aborted) end('Connection lost', 'Check your network and reconnect.');
  }
}

function receive(next) {
  if (next.pending) {
    message('Waiting for approval', 'Match this code with the presenter.', String(next.pending));
    return;
  }
  if (next.recording) {
    if (next.key) key = next.key;
    replay ??= new Recording();
    replay.update(next.recording);
    return;
  }
  if (next.key) {
    key = next.key;
    el('screens').hidden = next.screens.length === 1;
    viewport.hidden = el('tools').hidden = el('playback').hidden = el('expand').hidden = false;
    for (const [index, item] of next.screens.entries()) {
      const button = document.createElement('button');
      const name = document.createElement('span');
      name.textContent = item.name;
      button.append(name);
      button.title = 'Pin ' + item.name + ' (' + (index + 1) + ')';
      button.addEventListener('click', () => { pin = index; choose(); });
      buttons.push(button);
      el('screens').append(button);
    }
  }
  next.screens.forEach((item, i) => {
    if ('shape' in item) shapes[i] = item.shape;
  });
  const changed = !state || state.focused !== next.focused;
  // A pause or seek inside a still frame needs no new image request.
  if (state && state.generation !== next.generation) clearPicture(next.screens[selected].revision);
  state = next;
  el('waiting').hidden = true;
  choose(changed);
  updateTime();
}

function choose(updateTabs = true) {
  if (!state) return;
  const index = pin ?? state.focused ?? selected;
  if (index !== selected) {
    clearPicture();
    resetZoom();
    selected = index;
  }
  if (updateTabs) {
    el('follow').setAttribute('aria-pressed', pin === null);
    buttons.forEach((button, i) => {
      button.setAttribute('aria-pressed', pin === i);
      button.classList.toggle('active', state.focused === i);
      button.setAttribute('aria-description', state.focused === i ? 'Active screen' : 'Pin this screen');
    });
    if (pin === null) buttons[selected]?.scrollIntoView({block:'nearest', inline:'nearest'});
  }
  if (el('gap').hidden && !loading && displayed !== state.screens[index].revision) loadPicture();
  if (!renderPending) renderPending = requestAnimationFrame(drawPointer);
}

// Coalesce updates while decoding a picture. A screen change or seek cancels
// the old request and invalidates even a decode that has already started.
async function loadPicture() {
  const request = loading = new AbortController();
  const revision = state.screens[selected].revision;
  try {
    let blob = state.screens[selected].blob;
    if (!blob) {
      const response = await post('/frame/' + selected + '/' + revision, key, request.signal);
      if (response.status === 410) return;
      if (!response.ok) throw new Error();
      blob = await response.blob();
    }
    const frame = await createImageBitmap(blob);
    if (!request.signal.aborted) {
      picture.width = frame.width;
      picture.height = frame.height;
      picture.getContext('2d', {alpha:false}).drawImage(frame, 0, 0);
      displayed = revision;
      screenBox.hidden = false;
      el('picture').setAttribute('aria-label', state.screens[selected].name);
      fit();
    }
    frame.close();
  } catch {
    if (!request.signal.aborted) {
      if (replay) replay.damaged();
      else end('Picture unavailable', 'Reconnect to resume viewing.');
    }
  } finally {
    if (loading === request) {
      loading = null;
      if (state && revision !== state.screens[selected].revision) loadPicture();
    }
  }
}

// Pan in CSS pixels. Keep the image centered along axes that still fit.
function fit() {
  el('fit').textContent = zoom === 1 ? 'Fit' : Math.round(zoom * 100) + '%';
  el('zoomOut').disabled = zoom === 1;
  el('zoomIn').disabled = zoom === 8;
  viewport.classList.toggle('zoomed', zoom > 1);
  if (screenBox.hidden || !picture.width) return;
  const w = stage.clientWidth, h = stage.clientHeight;
  const scale = Math.min(w / picture.width, h / picture.height) * zoom;
  const width = picture.width * scale, height = picture.height * scale;
  const clamp = (value, edge) => Math.sign(value) * Math.min(Math.abs(value), Math.max(0, edge / 2));
  panX = clamp(panX, width - w);
  panY = clamp(panY, height - h);
  screenBox.style.width = width + 'px';
  screenBox.style.height = height + 'px';
  screenBox.style.transform = 'translate3d(' + ((w-width)/2 + panX) + 'px,' + ((h-height)/2 + panY) + 'px,0)';
  drawPointer();
}

function resetZoom() {
  zoom = 1;
  panX = panY = 0;
  fit();
}

// Scale around the fingers or mouse, leaving the same pixel under them.
function magnify(factor, x = 0, y = 0) {
  const next = Math.min(8, Math.max(1, zoom * factor));
  panX = x - (x - panX) * next / zoom;
  panY = y - (y - panY) * next / zoom;
  zoom = next;
  fit();
}

function controls(show) {
  document.body.classList.toggle('clean', !show);
  viewport.setAttribute('aria-label', show ? 'Hide player controls' : 'Show player controls');
  if (!show) viewport.focus({preventScroll:true});
}

function toggleControls() {
  if (state) controls(document.body.classList.contains('clean'));
}

function feedback(text) {
  const box = el('feedback');
  box.textContent = text;
  box.hidden = false;
  clearTimeout(feedbackTimer);
  feedbackTimer = setTimeout(() => { box.hidden = true; }, 1300);
}

let drawn;
function drawPointer() {
  renderPending = null;
  const position = state?.screens[selected]?.pointer;
  cursor.hidden = !position || screenBox.hidden;
  if (cursor.hidden) return;
  const shape = shapes[selected];
  if (shape !== drawn || !cursor.width) {
    cursor.width = shape?.width || 22;
    cursor.height = shape?.height || 29;
    const ctx = cursor.getContext('2d');
    if (shape) {
      const pixels = Uint8ClampedArray.from(atob(shape.pixels), c => c.charCodeAt(0));
      ctx.putImageData(new ImageData(pixels, shape.width, shape.height), 0, 0);
    } else {
      const path = new Path2D('M2 2 L2 24 L8 18 L12 27 L16 25 L12 16 L20 16 Z');
      ctx.lineWidth = 2;
      ctx.fillStyle = '#101820';
      ctx.strokeStyle = '#fff';
      ctx.fill(path);
      ctx.stroke(path);
    }
    drawn = shape;
  }
  const [x, y, width, height] = position;
  const sx = screenBox.clientWidth / width, sy = screenBox.clientHeight / height;
  const scale = Math.max(sx, 15 / cursor.width);
  cursor.style.width = cursor.width * scale + 'px';
  cursor.style.height = cursor.height * scale + 'px';
  const left = x * sx - (shape?.x ?? 2) * scale;
  const top = y * sy - (shape?.y ?? 2) * scale;
  cursor.style.transform = 'translate3d(' + left + 'px,' + top + 'px,0)';
}

function duration(ms) {
  const value = Math.floor(Math.max(0, ms) / 1000);
  const two = n => String(n).padStart(2, '0');
  const hours = Math.floor(value / 3600), minutes = Math.floor(value / 60) % 60;
  return (hours ? hours + ':' + two(minutes) : minutes) + ':' + two(value % 60);
}

function text(id, value) {
  const node = el(id);
  if (node.textContent !== value) node.textContent = value;
}

// The thumb and labels share the retained range, even as old pictures expire.
function showPosition(at, oldest, now) {
  const position = duration(at - oldest), total = duration(now - oldest);
  const delay = duration(now - at);
  const progress = 100 * (at - oldest) / Math.max(1, now - oldest);
  el('timeline').style.setProperty('--played', progress + '%');
  slider.setAttribute('aria-valuetext', position + ' of ' + total);

  // Changing the inline clocks would move the track under the pointer.
  if (dragging) {
    text('preview', position + '  ·  −' + delay);
    return;
  }
  text('time', position);
  text('total', total);
  text('behind', state.paused ? 'Paused' : '−' + delay);
  el('behind').hidden = state.live || Boolean(replay && !replay.range.follow && !state.paused);
}

let lastClock;
function updateTime() {
  if (dragging) return;
  const {live, paused, now, oldest, position} = state;
  // Cursor metadata can arrive at 60 Hz. Leave the controls alone between
  // clock ticks, except for seeks, pause and changes to the retained range.
  const clock = [state.generation, live, paused, Math.floor(now / 100), oldest, Math.floor(position / 100)].join('/');
  if (lastClock === clock) return;
  lastClock = clock;
  slider.min = oldest;
  slider.max = Math.max(oldest + 1, now);
  slider.value = position;
  showPosition(position, oldest, now);
  const archive = replay && !replay.range.follow;
  text('live', archive ? 'Replay' : live ? 'Live' : 'Go live');
  text('liveShortcut', archive ? 'Restart recording' : 'Return to live');
  el('live').title = archive ? 'Restart recording (L)' : 'Return to live (L)';
  el('live').setAttribute('aria-pressed', live);
  el('playIcon').setAttribute('d', paused ? 'M6 4L20 12L6 20Z' : 'M6 4h4v16H6zm8 0h4v16h-4z');
  el('pause').title = (paused ? 'Play' : 'Pause') + ' (Space)';
  el('pause').setAttribute('aria-label', paused ? 'Play' : 'Pause');
  el('back').disabled = position <= oldest;
  el('forward').disabled = live || position >= now;
}

let commands = Promise.resolve();
function seek(at, paused = false) {
  if (replay) {
    replay.seek(at, paused);
    return;
  }
  const session = stream;
  commands = commands.then(async () => {
    if (session.signal.aborted) return;
    const response = await post('/seek', key, session.signal, JSON.stringify({at, paused}));
    if (!response.ok) throw new Error();
  }).catch(() => {
    if (!session.signal.aborted) end('Playback stopped', 'Reconnect to resume viewing.');
  });
}

function skip(ms) {
  const target = Math.max(state.oldest, state.position + ms);
  seek(target >= state.now ? null : target, state.paused);
}

el('retry').onclick = connect;
el('follow').onclick = () => { pin = null; choose(); };
el('pause').onclick = () => {
  if (replay && !replay.range.follow && state.position >= state.now) seek(state.oldest);
  else seek(state.position, !state.paused);
};
el('back').onclick = () => skip(-10000);
el('forward').onclick = () => skip(10000);
el('live').onclick = () => seek(replay && !replay.range.follow ? state.oldest : null);
slider.onpointerdown = () => { dragging = true; };
slider.oninput = () => {
  dragging = true;
  el('preview').hidden = false;
  showPosition(slider.valueAsNumber, Number(slider.min), Number(slider.max));
};
function releaseSlider() {
  dragging = false;
  el('preview').hidden = true;
  lastClock = null;
}
slider.onchange = () => {
  const at = slider.valueAsNumber;
  releaseSlider();
  if (state) seek(at >= Number(slider.max) ? null : at, state.paused);
};
slider.onpointerup = slider.onpointercancel = slider.onblur = releaseSlider;
el('zoomOut').onclick = () => magnify(1 / 1.5);
el('zoomIn').onclick = () => magnify(1.5);
el('fit').onclick = resetZoom;
el('help').onclick = () => shortcuts.showModal();

function point(event) {
  const rect = stage.getBoundingClientRect();
  return {x:event.clientX - rect.left - rect.width / 2, y:event.clientY - rect.top - rect.height / 2};
}
function gesture() {
  const [a, b] = contacts.values();
  if (!b) return a;
  return {x:(a.x+b.x)/2, y:(a.y+b.y)/2, distance:Math.hypot(a.x-b.x, a.y-b.y)};
}
let tap;
viewport.onpointerdown = event => {
  if (event.button !== 0 || contacts.size >= 2) return;
  viewport.setPointerCapture(event.pointerId);
  contacts.set(event.pointerId, point(event));
  tap = contacts.size === 1 ? point(event) : null;
};
viewport.onpointermove = event => {
  if (!contacts.has(event.pointerId)) return;
  const previous = gesture();
  contacts.set(event.pointerId, point(event));
  const current = gesture();
  if (tap && Math.hypot(current.x - tap.x, current.y - tap.y) > 5) tap = null;
  if (zoom === 1 && !current.distance) return;
  panX += current.x - previous.x;
  panY += current.y - previous.y;
  if (previous.distance && current.distance) {
    magnify(current.distance / previous.distance, current.x, current.y);
  } else if (zoom > 1) {
    fit();
  }
};
viewport.onpointerup = event => {
  if (contacts.delete(event.pointerId) && tap) toggleControls();
  tap = null;
};
viewport.onlostpointercapture = viewport.onpointercancel = event => {
  contacts.delete(event.pointerId);
  tap = null;
};
viewport.addEventListener('wheel', event => {
  if (event.ctrlKey || event.metaKey) return;
  event.preventDefault();
  const {x, y} = point(event);
  magnify(event.deltaY > 0 ? 1 / 1.15 : 1.15, x, y);
}, {passive:false});

// On phones without the fullscreen API, the in-page view still fills the tab.
function updateFullscreen() {
  const full = Boolean(document.fullscreenElement);
  const label = full ? 'Exit full screen' : 'Full screen';
  el('expand').setAttribute('aria-label', label);
  el('expand').title = label + ' (F)';
  el('corners').setAttribute('d', full ?
    'M4 9h5V4m6 0v5h5M4 15h5v5m6 0v-5h5' : 'M4 9V4h5m6 0h5v5M4 15v5h5m6 0h5v-5');
  if (!full) controls(true);
}
el('expand').onclick = async () => {
  if (document.fullscreenElement) {
    await document.exitFullscreen().catch(() => {});
    return;
  }
  controls(false);
  try { await document.documentElement.requestFullscreen?.(); } catch { /* In-page view. */ }
};
document.onfullscreenchange = updateFullscreen;
document.addEventListener('keydown', event => {
  if (!state || shortcuts.open || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.target === slider && ['Home','End','ArrowUp','ArrowDown'].includes(event.key)) return;
  if (event.key === ' ' && event.target.closest('button') && event.target.matches(':focus-visible')) return;
  const k = event.key.toLowerCase();
  if (k === ' ') el('pause').click();
  else if (k === 'arrowleft') el('back').click();
  else if (k === 'arrowright') el('forward').click();
  else if (k === 'l') el('live').click();
  else if (k === '0') el('follow').click();
  else if (/^[1-8]$/.test(k)) buttons[Number(k) - 1]?.click();
  else if (k === '+' || k === '=') el('zoomIn').click();
  else if (k === '-') el('zoomOut').click();
  else if (k === 'r') resetZoom();
  else if (k === 'f') el('expand').click();
  else if (k === '?' && !event.repeat) shortcuts.showModal();
  else if (k === 'h' || (k === 'enter' && event.target === viewport)) toggleControls();
  else if (k === 'escape') controls(true);
  else return;
  if (document.body.classList.contains('clean') && ['+', '=', '-', 'r'].includes(k)) feedback(el('fit').textContent);
  event.preventDefault();
});
new ResizeObserver(fit).observe(stage);
window.onpagehide = () => end('Viewing paused', offline ? 'Open the files again to continue.' : 'Reconnect to continue.');
if (offline) {
  message('Open a recording', 'Choose one or more numbered .gcast files from the same share. Files stay on this device.');
  el('openFiles').hidden = false;
  el('openFiles').onclick = () => el('files').click();
  el('files').onchange = async event => {
    const files = new Map();
    try {
      for (const file of event.target.files) {
        const n = Number(file.name.slice(0,10));
        requireRecording(/^\d{10}\.gcast$/.test(file.name) && n > 0 && n <= 4294967295 && !files.has(n));
        files.set(n,file);
      }
      if (!files.size) return;
      requireRecording(files.size <= 1000000);
      end('Opening recording…', '');
      key = 'offline';
      pin = null;
      selected = 0;
      resetZoom();
      const player = replay = new Recording(files);
      el('openFiles').disabled = true;
      await player.open();
    } catch {
      end('Unable to open recording', 'Choose complete, unmodified files from one recording folder.');
    } finally {
      el('openFiles').disabled = false;
      event.target.value = '';
    }
  };
} else connect();
