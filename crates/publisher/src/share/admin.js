'use strict';

const el = id => document.getElementById(id);
const token = location.hash.slice(1);
history.replaceState(null, '', '/');
let current, formSignature, rosterSignature, dirty = false, busy = false, revision = 0;

async function request(command, args = {}) {
  const response = await fetch('/control', {
    method: 'POST', credentials: 'omit', cache: 'no-store', redirect: 'error',
    headers: {Authorization:'Bearer ' + token, 'Content-Type':'application/json'},
    body: JSON.stringify({command, ...args}),
  });
  if (response.status === 403) throw new Error('Open a fresh desktop page with gcpub share ui.');
  if (!response.ok) throw new Error(await response.text());
  return response.json();
}

const MiB = 1024 * 1024;
let unit = 1024;

function size(bytes) {
  if (!bytes) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const power = Math.min(units.length - 1, Math.floor(Math.log2(bytes) / 10));
  return Number((bytes / 1024 ** power).toFixed(2)) + ' ' + units[power];
}

function clock(ms) {
  const s = Math.floor(ms / 1000);
  const two = n => String(n).padStart(2, '0');
  return Math.floor(s / 3600) + ':' + two(Math.floor(s / 60) % 60) + ':' + two(s % 60);
}

function renderUsage(data) {
  const usage = data.playback;
  el('stats').hidden = !usage;
  if (!usage) return;
  const disk = data.settings.playback_disk_mib;
  const limit = (disk || 1024) * MiB;
  const used = disk ? usage.disk_bytes : usage.memory_bytes;
  el('retained').textContent = clock(usage.retained_ms) + ' retained';
  el('medium').textContent = disk ? 'Disk' : 'Memory';
  el('amount').textContent = size(used) + ' / ' + size(limit);
  el('usage').max = limit;
  el('usage').value = used;
  el('usage').title = used.toLocaleString() + ' bytes';
  el('details').textContent = disk ?
    size(usage.retained_disk_bytes) + ' of earlier pictures. About ' + size(usage.memory_bytes) + ' in memory.' :
    'Estimated size of pictures and cursor history.';
}

function storageOptions() {
  const disk = el('disk').checked;
  const input = el('diskSize');
  el('diskOptions').hidden = input.disabled = !disk;
  input.min = 1 / unit;
  input.max = 4294967295 / unit;
  input.setCustomValidity(disk && input.value && !Number.isInteger(input.valueAsNumber * unit) ?
    'Choose a whole number of MiB.' : '');
  el('retention').textContent = disk ?
    'Older pictures use a temporary file that grows as needed. At the limit, new pictures replace the oldest.' :
    'Up to 1 GiB in memory. The oldest changes drop off first.';
}

el('diskUnit').oninput = () => {
  const input = el('diskSize'), next = Number(el('diskUnit').value);
  if (input.value) input.value = input.valueAsNumber * unit / next;
  unit = next;
};

function renderForm(status) {
  const settings = status.settings;
  el('origin').value = settings.origin;
  el('fps').value = settings.fps;
  el('edge').value = settings.max_edge;
  el('quality').value = settings.jpeg_quality;
  el('recordingSize').value = settings.recording_disk_mib;
  const disk = settings.playback_disk_mib;
  el(disk ? 'disk' : 'ram').checked = true;
  unit = disk % 1024 ? 1 : 1024;
  el('diskUnit').value = unit;
  el('diskSize').value = (disk || 2048) / unit;
  storageOptions();
  el('lan').value = settings.auto_approve || '';
  const group = el('outputs');
  group.replaceChildren();
  if (!status.available) {
    group.textContent = 'Choose screens in the desktop portal when sharing starts.';
    return;
  }
  for (const name of status.available) {
    const box = document.createElement('input'), label = document.createElement('label');
    box.type = 'checkbox';
    box.checked = settings.outputs.length === 0 || settings.outputs.includes(name);
    box.value = name;
    const text = document.createElement('span');
    text.textContent = name;
    label.append(box, text);
    group.append(label);
  }
}

function renderViewers(viewers) {
  const list = el('viewers');
  list.replaceChildren();
  el('count').textContent = viewers.length;
  if (!viewers.length) list.textContent = 'No viewers connected.';
  for (const viewer of viewers) {
    const row = document.createElement('div'), label = document.createElement('div');
    const title = document.createElement('strong'), detail = document.createElement('small');
    const pending = viewer.admission === 'pending';
    row.className = 'row';
    title.textContent = (pending ? 'Request ' : 'Watching · ') + viewer.code;
    if (pending) title.className = 'request';
    detail.textContent = viewer.address + (viewer.admission === 'lan' ? ' · LAN' : '');
    label.append(title, detail);
    row.append(label);
    const actions = document.createElement('div');
    actions.className = 'actions';
    function action(text, command, style) {
      const button = document.createElement('button');
      button.textContent = text;
      button.className = style;
      button.onclick = () => run(command, {code:viewer.code});
      actions.append(button);
    }
    if (pending) {
      action('Deny', 'deny', '');
      action('Approve', 'approve', 'primary');
    } else {
      action('Disconnect', 'revoke', 'stop');
    }
    row.append(actions);
    list.append(row);
  }
}

function renderRecording(data, locked) {
  const saved = data.recording, replay = data.replay;
  el('saved').hidden = !saved && !replay;
  el('replay').hidden = locked;
  el('playFolder').disabled = locked;
  if (locked || current?.link || current?.starting) {
    el('record').checked = Boolean(locked && saved && !saved.finished && !saved.error);
  }
  const path = data.replay_directory || saved?.directory || '';
  if (el('directory').textContent !== path) {
    if (path && (!el('folder').value || el('folder').value === el('directory').textContent)) el('folder').value = path;
    el('directory').textContent = path;
  }
  const count = replay?.files ?? saved?.files ?? 0;
  const mode = replay ? (replay.follow ? 'Following' : 'Playing') :
    saved?.error || saved?.finished ? 'Saved' : 'Recording';
  el('fileCount').textContent = mode + ' · ' + count + (count === 1 ? ' file' : ' files') +
    (saved ? ' · ' + size(saved.bytes) : '');
  el('recordError').textContent = saved?.error ? 'Recording stopped. ' + saved.error : '';
  el('fileHint').textContent = locked ? 'Open saved files locally without a connection.' :
    'Share a folder with the same access rules, or open files offline.';
}

function render(data) {
  const live = Boolean(data.link);
  const locked = live || data.starting;
  renderRecording(data, locked);
  current = data;
  const form = JSON.stringify([data.settings, data.available]);
  if (dirty ? locked : form !== formSignature) {
    renderForm(data);
    formSignature = form;
    dirty = false;
  }
  const roster = JSON.stringify(data.viewers);
  if (roster !== rosterSignature) {
    renderViewers(data.viewers);
    rosterSignature = roster;
  }
  const recording = live && data.recording && !data.recording.finished && !data.recording.error;
  el('state').textContent = data.replay ? 'Replay' : recording ? 'Recording' :
    live ? 'Live' : data.starting ? 'Starting…' : 'Idle';
  el('state').classList.toggle('live', live);
  renderUsage(data);
  for (const box of el('outputs').querySelectorAll('input')) {
    box.parentElement.classList.toggle('active', data.focused === box.value);
  }
  el('fields').disabled = locked;
  el('save').disabled = locked || !dirty;
  el('save').hidden = locked;
  el('toggle').disabled = false;
  el('toggle').className = locked ? 'stop' : 'primary';
  el('toggleText').textContent = locked ? 'Stop sharing' : el('record').checked ? 'Start and record' : 'Start sharing';
  el('toggle').querySelector('path').setAttribute('d', locked ? 'M6 6h12v12H6z' : 'm8 5 11 7-11 7z');
  el('empty').textContent = data.starting ? 'Preparing the share…' : 'Start sharing to create a private viewer link.';
  el('empty').hidden = live;
  el('invitation').hidden = !live;
  el('address').textContent = data.settings.origin.replace('https://', '') + '/#…';
  el('explain').textContent = locked ?
    (data.focused ? 'Focused screen · ' + data.focused + '. ' : '') + 'Stop sharing to edit settings.' :
    'The pointer moves independently of the frame rate.';
  if (data.error) el('error').textContent = data.error;
}

function settings() {
  const outputs = Array.from(document.querySelectorAll('#outputs :checked'), box => box.value);
  if (current.available && !outputs.length) throw new Error('Select at least one screen.');
  return {
    origin:el('origin').value.trim(), fps:el('fps').valueAsNumber,
    max_edge:el('edge').valueAsNumber, jpeg_quality:el('quality').valueAsNumber,
    playback_disk_mib:el('disk').checked ? el('diskSize').valueAsNumber * unit : 0,
    recording_disk_mib:el('recordingSize').valueAsNumber,
    outputs, portal:!current.available, auto_approve:el('lan').value.trim() || 'off',
  };
}

async function run(command, args) {
  const id = ++revision;
  busy = true;
  el('notice').textContent = el('error').textContent = '';
  try {
    const opening = command === 'start' || command === 'replay';
    if (command === 'set' || command === 'start' || (command === 'replay' && dirty)) {
      if (!el('settings').reportValidity()) return;
      const config = settings();
      el('toggle').disabled = el('save').disabled = true;
      const saved = await request('set', config);
      dirty = false;
      formSignature = null;
      render(saved);
      if (command === 'set') {
        el('notice').textContent = 'Settings saved.';
        return;
      }
    }
    if (opening) render({...current, starting:true});
    const result = await request(command, args);
    if (id === revision) render(result);
  } catch (error) {
    if (id === revision) {
      if (current) render({...current, starting:false});
      el('error').textContent = error.message;
    }
  } finally {
    if (id === revision) busy = false;
  }
}

async function refresh() {
  if (!busy) {
    const id = revision;
    try {
      const data = await request('status');
      if (id === revision) render(data);
    } catch (error) {
      if (id === revision) el('error').textContent = error.message;
    }
  }
  setTimeout(refresh, current?.link ? 1000 : 3000);
}

el('settings').oninput = event => {
  if (event.target === el('record')) {
    el('toggleText').textContent = event.target.checked ? 'Start and record' : 'Start sharing';
    return;
  }
  dirty = true;
  storageOptions();
  el('save').disabled = false;
  el('notice').textContent = el('error').textContent = '';
};
el('settings').onsubmit = event => { event.preventDefault(); run('set'); };
el('toggle').onclick = () => current.link || current.starting ? run('stop') : run('start', {record:el('record').checked});
el('replay').onsubmit = event => {
  event.preventDefault();
  run('replay', {directory:el('folder').value, follow:el('followFiles').checked});
};
el('copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText(current.link);
    el('notice').textContent = 'Private link copied.';
    el('copy').classList.add('copied');
    setTimeout(() => el('copy').classList.remove('copied'), 1600);
  } catch {
    el('error').textContent = 'Clipboard unavailable. Get the link with gcpub share status.';
  }
};
if (token) refresh();
else el('error').textContent = 'Open the desktop page with gcpub share ui.';
