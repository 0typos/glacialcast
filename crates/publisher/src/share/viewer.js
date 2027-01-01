'use strict';

const el = id => document.getElementById(id);
const invitation = location.hash.slice(1);
history.replaceState(null, '', '/');
// A new invitation opened in this tab may be a fragment-only navigation.
window.onhashchange = () => { if (location.hash) location.reload(); };
const stage = el('stage'), screenBox = el('screen');
const picture = el('picture'), cursor = el('pointer'), slider = el('seek');
let state, key, stream, watchdog, loading, displayed, renderPending;
let pin = null, selected = 0, dragging = false;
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
  el('retry').hidden = !retry;
  el('waiting').hidden = false;
}

function clearPicture() {
  loading?.abort();
  loading = displayed = null;
  screenBox.hidden = true;
  picture.width = cursor.width = 0;
}

function end(title, hint) {
  stream?.abort();
  clearTimeout(watchdog);
  clearPicture();
  key = state = null;
  shapes.length = buttons.length = 0;
  el('screens').replaceChildren(el('follow'));
  el('screens').hidden = el('playback').hidden = el('expand').hidden = true;
  document.body.classList.remove('clean');
  message(title, hint, '', Boolean(invitation));
}

async function connect() {
  if (!invitation) {
    message('Invitation required', 'Open the private link from the presenter.');
    return;
  }
  message('Connecting…', '');
  pin = null;
  selected = 0;
  const session = stream = new AbortController();
  try {
    const response = await post('/watch', invitation, session.signal);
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
  if (next.key) {
    key = next.key;
    el('screens').hidden = el('playback').hidden = el('expand').hidden = false;
    for (const [index, item] of next.screens.entries()) {
      const button = document.createElement('button');
      button.textContent = item.name;
      button.addEventListener('click', () => { pin = index; choose(); });
      buttons.push(button);
      el('screens').append(button);
    }
  }
  next.screens.forEach((item, i) => {
    if ('shape' in item) shapes[i] = item.shape;
  });
  if (state && state.generation !== next.generation) clearPicture();
  state = next;
  el('waiting').hidden = true;
  choose();
  updateTime();
}

function choose() {
  if (!state) return;
  const index = pin ?? state.focused ?? selected;
  if (index !== selected) clearPicture();
  selected = index;
  el('follow').setAttribute('aria-pressed', pin === null);
  buttons.forEach((button, i) => {
    button.setAttribute('aria-pressed', pin === i);
    button.classList.toggle('active', state.focused === i);
    button.title = 'Pin ' + state.screens[i].name + (state.focused === i ? ' · Active' : '');
  });
  if (!loading && displayed !== state.screens[index].revision) loadPicture();
  if (!renderPending) renderPending = requestAnimationFrame(drawPointer);
}

// Coalesce updates while decoding a picture. A focus switch or seek cancels
// the old request and invalidates even a decode that has already started.
async function loadPicture() {
  const request = loading = new AbortController();
  const revision = state.screens[selected].revision;
  try {
    const response = await post('/frame/' + selected + '/' + revision, key, request.signal);
    if (response.status === 410) return;
    if (!response.ok) throw new Error();
    const frame = await createImageBitmap(await response.blob());
    if (!request.signal.aborted) {
      picture.width = frame.width;
      picture.height = frame.height;
      picture.getContext('2d', {alpha:false}).drawImage(frame, 0, 0);
      displayed = revision;
      screenBox.hidden = false;
      fit();
    }
    frame.close();
  } catch {
    if (!request.signal.aborted) end('Picture unavailable', 'Reconnect to resume viewing.');
  } finally {
    if (loading === request) {
      loading = null;
      if (state && revision !== state.screens[selected].revision) loadPicture();
    }
  }
}

function fit() {
  if (screenBox.hidden || !picture.width) return;
  const scale = Math.min(stage.clientWidth / picture.width, stage.clientHeight / picture.height);
  screenBox.style.width = picture.width * scale + 'px';
  screenBox.style.height = picture.height * scale + 'px';
  drawPointer();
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
  const seconds = Math.floor(Math.max(0, ms) / 1000);
  return Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
}

function updateTime() {
  if (!dragging) {
    slider.min = state.oldest;
    slider.max = Math.max(state.oldest + 1, state.now);
    slider.value = state.position;
    el('time').textContent = state.live ? duration(state.now - state.oldest) : '−' + duration(state.now - state.position);
  }
  el('live').setAttribute('aria-pressed', state.live);
  el('playIcon').setAttribute('d', state.paused ? 'M7 4L19 12L7 20Z' : 'M8 5v14M16 5v14');
  el('pause').title = state.paused ? 'Play' : 'Pause';
  el('pause').setAttribute('aria-label', el('pause').title);
}

let commands = Promise.resolve();
function seek(at, paused = false) {
  const session = stream;
  commands = commands.then(async () => {
    if (session.signal.aborted) return;
    const response = await post('/seek', key, session.signal, JSON.stringify({at, paused}));
    if (!response.ok) throw new Error();
  }).catch(() => {
    if (!session.signal.aborted) end('Playback stopped', 'Reconnect to resume viewing.');
  });
}

el('retry').onclick = connect;
el('follow').onclick = () => { pin = null; choose(); };
el('pause').onclick = () => seek(state.position, !state.paused);
el('back').onclick = () => seek(Math.max(state.oldest, state.position - 10000), state.paused);
el('live').onclick = () => seek(null);
slider.onpointerdown = () => { dragging = true; };
slider.oninput = () => {
  dragging = true;
  el('time').textContent = '−' + duration(state.now - slider.valueAsNumber);
};
slider.onchange = () => {
  dragging = false;
  seek(slider.valueAsNumber, state.paused);
};
slider.onpointerup = slider.onpointercancel = slider.onblur = () => { dragging = false; };
el('expand').onclick = async () => {
  document.body.classList.add('clean');
  try { await document.documentElement.requestFullscreen?.(); } catch { /* Keep the in-page view. */ }
};
stage.onclick = () => {
  if (!document.body.classList.contains('clean')) return;
  document.body.classList.remove('clean');
  if (document.fullscreenElement) document.exitFullscreen();
};
document.onfullscreenchange = () => { if (!document.fullscreenElement) document.body.classList.remove('clean'); };
new ResizeObserver(fit).observe(stage);
window.onpagehide = () => end('Viewing paused', 'Reconnect to continue.');
connect();
