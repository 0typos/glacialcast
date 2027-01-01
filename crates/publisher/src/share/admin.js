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

function renderForm(status) {
  const settings = status.settings;
  el('origin').value = settings.origin;
  el('fps').value = settings.fps;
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
    label.append(box, document.createTextNode(name));
    group.append(label);
  }
}

function renderViewers(viewers) {
  const list = el('viewers');
  list.replaceChildren();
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

function render(data) {
  current = data;
  const live = Boolean(data.link);
  const locked = live || data.starting;
  const form = JSON.stringify([data.settings, data.available]);
  if (form !== formSignature && (!dirty || locked)) {
    renderForm(data);
    formSignature = form;
    dirty = false;
  }
  const roster = JSON.stringify(data.viewers);
  if (roster !== rosterSignature) {
    renderViewers(data.viewers);
    rosterSignature = roster;
  }
  el('state').textContent = live ? 'Live' : data.starting ? 'Starting…' : 'Idle';
  el('state').classList.toggle('live', live);
  el('fields').disabled = locked;
  el('save').disabled = locked || !dirty;
  el('save').hidden = locked;
  el('toggle').disabled = false;
  el('toggle').className = locked ? 'stop' : 'primary';
  el('toggle').textContent = locked ? 'Stop sharing' : 'Start sharing';
  el('empty').hidden = live;
  el('invitation').hidden = !live;
  el('address').textContent = data.settings.origin.replace('https://', '') + '/#…';
  el('explain').textContent = locked ?
    (data.focused ? 'Focused screen · ' + data.focused + '. ' : '') + 'Stop sharing to edit settings.' :
    'Enter a private subnet such as 192.168.1.0/24. Leave blank to approve every request.';
  if (data.error) el('error').textContent = data.error;
}

function settings() {
  const outputs = Array.from(document.querySelectorAll('#outputs :checked'), box => box.value);
  if (current.available && !outputs.length) throw new Error('Select at least one screen.');
  return {
    origin:el('origin').value.trim(), fps:el('fps').valueAsNumber,
    outputs, portal:!current.available, auto_approve:el('lan').value.trim() || 'off',
  };
}

async function run(command, args) {
  const id = ++revision;
  busy = true;
  el('notice').textContent = el('error').textContent = '';
  try {
    if (command === 'set' || command === 'start') {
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
      render({...saved, starting:true});
    }
    const result = await request(command, args);
    if (id === revision) render(result);
  } catch (error) {
    if (id === revision) {
      if (current) render(current);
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

el('settings').oninput = () => {
  dirty = true;
  el('save').disabled = false;
  el('notice').textContent = el('error').textContent = '';
};
el('settings').onsubmit = event => { event.preventDefault(); run('set'); };
el('toggle').onclick = () => run(current.link || current.starting ? 'stop' : 'start');
el('copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText(current.link);
    el('notice').textContent = 'Private link copied.';
  } catch {
    el('error').textContent = 'Clipboard unavailable. Get the link with gcpub share status.';
  }
};
if (token) refresh();
else el('error').textContent = 'Open the desktop page with gcpub share ui.';
