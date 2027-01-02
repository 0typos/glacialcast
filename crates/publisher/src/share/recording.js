'use strict';

// GCR1 contains a bounded JSON index, JPEG bytes in screen order, and a
// SHA-256 trailer. Treat a file from the picker exactly like a received file.
const period = 2000, fileLimit = 64 * 1024 * 1024;
function requireRecording(ok) {
  if (!ok) throw new Error('Invalid or damaged recording file.');
}

function ordered(items, at, duration) {
  requireRecording(Array.isArray(items) && items.length > 0 && items.length <= 4096);
  let previous = 0;
  for (const item of items) {
    const t = at(item);
    requireRecording(Number.isInteger(t) && t >= previous && t < duration);
    previous = t;
  }
  requireRecording(at(items[0]) === 0);
}

// Check the dimensions of the publisher's baseline JPEG before asking a
// browser to allocate a bitmap, including for files opened without a server.
function checkJpeg(bytes) {
  const data = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  requireRecording(data.getUint16(0) === 0xffd8 && data.getUint16(bytes.length - 2) === 0xffd9);
  let at = 2;
  while (at + 4 < bytes.length) {
    const marker = data.getUint16(at), length = data.getUint16(at + 2);
    requireRecording(length >= 2 && at + 2 + length <= bytes.length);
    if (marker === 0xffc0) {
      requireRecording(length >= 8);
      const h = data.getUint16(at + 5), w = data.getUint16(at + 7);
      requireRecording(h && h <= 4096 && w && w <= 4096);
      return;
    }
    requireRecording(marker === 0xffdb || marker === 0xffc4 || (marker >= 0xffe0 && marker <= 0xffef));
    at += 2 + length;
  }
  requireRecording(false);
}

async function readRecording(file, number) {
  requireRecording(file.size >= 40 && file.size <= fileLimit);
  const data = new Uint8Array(await file.arrayBuffer());
  const end = data.length - 32, length = new DataView(data.buffer).getUint32(4, true);
  requireRecording(String.fromCharCode(...data.subarray(0,4)) === 'GCR1' && length <= 4194304 && length + 8 <= end);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data.subarray(0,end)));
  requireRecording(digest.every((b,i) => data[end+i] === b));
  const index = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(data.subarray(8,8+length)));
  const {screens, focus, shapes, duration, session} = index;
  requireRecording(index.number === number && Number.isInteger(duration) && duration > 0 && duration <= period);
  requireRecording(typeof session === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(session));
  requireRecording(Array.isArray(screens) && screens.length && screens.length <= 8);
  ordered(focus, f => f[0], duration);
  for (const [at,i] of focus) requireRecording(i === null || (Number.isInteger(i) && i >= 0 && i < screens.length));
  requireRecording(Array.isArray(shapes) && shapes.length <= 4096);
  for (const s of shapes) {
    requireRecording([s.width,s.height].every(v => Number.isInteger(v) && v > 0 && v <= 512));
    requireRecording([s.x,s.y].every(v => Number.isInteger(v) && Math.abs(v) <= 512));
    requireRecording(typeof s.pixels === 'string' && atob(s.pixels).length === s.width*s.height*4);
  }
  const names = new Set();
  let offset = 8 + length;
  for (const screen of screens) {
    const {name,pictures,pointers} = screen;
    requireRecording(typeof name === 'string' && name && new TextEncoder().encode(name).length <= 128 &&
      !/[\u0000-\u001f\u007f-\u009f]/.test(name) && !names.has(name));
    names.add(name);
    ordered(pictures, p => p.at, duration);
    ordered(pointers, p => p.at, duration);
    for (const {position,shape} of pointers) {
      if (position !== null) {
        const [x,y,w,h] = position;
        requireRecording(position.length === 4 && [x,y].every(Number.isFinite) &&
          [w,h].every(v => Number.isInteger(v) && v > 0 && v <= 65536) && x >= 0 && y >= 0 && x <= w && y <= h);
      }
      requireRecording(shape === null || (position && Number.isInteger(shape) && shape >= 0 && shape < shapes.length));
    }
    for (const p of pictures) {
      requireRecording(Number.isSafeInteger(p.length) && p.length > 0 && p.length <= end-offset);
      checkJpeg(data.subarray(offset, offset+p.length));
      p.revision = number + '/' + offset;
      p.blob = file.slice(offset,offset+p.length,'image/jpeg');
      offset += p.length;
    }
  }
  requireRecording(offset === end);
  return index;
}

function recordingScene(chunk, ms) {
  const focused = chunk.focus.findLast(f => f[0] <= ms)[1];
  const screens = chunk.screens.map(s => {
    const {blob,revision} = s.pictures.findLast(p => p.at <= ms);
    const p = s.pointers.findLast(p => p.at <= ms);
    return {name:s.name,blob,revision,pointer:p.position,shape:chunk.shapes[p.shape] ?? null};
  });
  return {focused,screens};
}

// Keep just the active file and one lookahead. Pausing and seeking do not
// change the publishing host's clock or any other browser's playback.
class Recording {
  constructor(files) {
    this.files = files;
    this.cache = new Map();
    this.generation = 0;
    this.paused = false;
  }

  close() {
    cancelAnimationFrame(this.frame);
    this.frame = null;
    this.request?.abort();
    this.cache.clear();
  }

  async open() {
    const numbers = [...this.files.keys()].sort((a,b) => a-b);
    const first = numbers[0], last = numbers.at(-1);
    const initial = await readRecording(this.files.get(first),first);
    const final = last === first ? initial : await readRecording(this.files.get(last),last);
    requireRecording(final.session === initial.session);
    if (this !== replay) return;
    this.names = JSON.stringify(initial.screens.map(s=>s.name));
    requireRecording(this.names === JSON.stringify(final.screens.map(s=>s.name)));
    this.cache.set(first,initial);
    this.update({first,last,session:initial.session,duration:final.duration,follow:false});
  }

  update(range) {
    if (!range.first) {
      if (this.range) {
        this.close();
        resetView();
        this.position = this.range = this.previous = this.still = undefined;
        this.paused = false;
      }
      message('Waiting for recording', 'Playback starts when complete files arrive.');
      return;
    }
    // A delayed file may fill a gap under a paused playhead or a prefetch.
    if (range.follow) {
      for (const [n,chunk] of this.cache) if (!chunk) this.cache.delete(n);
    }
    this.range = range;
    this.oldest = (range.first-1)*period;
    this.end = (range.last-1)*period + range.duration;
    if (this.position === undefined) {
      this.live = range.follow;
      this.position = this.live ? this.edge() : this.oldest;
      this.bufferUntil = performance.now() + 2000;
    } else if (this.position < this.oldest || this.position > this.end) {
      this.position = Math.max(this.oldest, Math.min(this.position, this.end));
      this.still = undefined;
      this.generation++;
    } else if (this.live && this.end-this.position > 10000) {
      this.position = this.edge();
      this.generation++;
    }
    this.schedule();
  }

  edge() { return Math.max(this.oldest,this.end-4000); }

  seek(at, paused) {
    this.bufferUntil = 0;
    this.live = !paused && at === null && this.range.follow;
    this.paused = paused;
    this.position = this.live ? this.edge() : Math.max(this.oldest, Math.min(at ?? this.end, this.end));
    // The end is exclusive. Keep showing the final millisecond even after
    // the same slider position becomes the beginning of the next file.
    this.still = paused ? Math.min(this.end - 1, this.position) : undefined;
    this.previous = null;
    this.request?.abort();
    this.generation++;
    for (const [n,chunk] of this.cache) if (!chunk) this.cache.delete(n);
    this.schedule();
  }

  async load(n) {
    if (this.request || this.cache.has(n) || n > this.range.last) return;
    const request = this.request = new AbortController();
    try {
      let file;
      if (this.files) file = this.files.get(n);
      else {
        const response = await post('/chunk/'+n, key, request.signal);
        if (response.status === 429) {
          this.retryAfter = performance.now()+250;
          return;
        }
        if (response.status === 403) {
          end('Viewing ended', 'The presenter closed access.');
          return;
        }
        if (response.ok) file = await response.blob();
      }
      const chunk = file ? await readRecording(file,n) : null;
      if (request.signal.aborted) return;
      if (chunk) {
        const names = JSON.stringify(chunk.screens.map(s=>s.name));
        requireRecording(chunk.session === this.range.session && (!this.names || names === this.names));
        this.names = names;
      }
      this.cache.set(n,chunk);
    } catch {
      if (!request.signal.aborted) this.cache.set(n,null);
    } finally {
      this.request = null;
      this.schedule();
    }
  }

  schedule() {
    if (this !== replay || this.frame || !this.range) return;
    this.frame = requestAnimationFrame(now => {
      this.frame = null;
      this.draw(now);
    });
  }

  damaged() {
    this.cache.set(this.current,null);
    clearPicture();
    this.schedule();
  }

  draw(now) {
    const buffering = this.live && this.end-this.oldest < 4000 && now < this.bufferUntil;
    const advance = !this.paused && !buffering && this.previous != null ? Math.max(0,now-this.previous) : 0;
    this.previous = now;
    this.position = Math.min(this.position+advance,this.end);
    if (this.position >= this.end) {
      this.previous = null;
      if (!this.range.follow) this.paused = true;
    }
    const position = Math.floor(this.position);
    const t = Math.max(this.oldest, Math.min(this.end-1, this.still ?? position));
    const n = Math.floor(t/period)+1, ms = t%period;
    this.current = n;
    for (const i of this.cache.keys()) if (i !== n && i !== n+1) this.cache.delete(i);
    const chunk = this.cache.get(n);
    if (chunk === undefined) {
      this.previous = null;
      if (now < this.retryAfter) this.schedule();
      else this.load(n);
      return;
    }
    if (!(now < this.retryAfter)) this.load(n+1);
    const gap = !chunk || ms >= chunk.duration;
    const details = {oldest:this.oldest,now:this.end,position,live:this.live,paused:this.paused,generation:this.generation};
    if (!gap) {
      const scene = recordingScene(chunk,ms);
      el('gap').hidden = true;
      receive({...scene,...details,key:state ? null : key});
    } else if (state) {
      clearPicture();
      el('gap').hidden = false;
      Object.assign(state,details);
      updateTime();
    } else {
      message('Recording gap','Waiting for a complete file.');
    }
    if (!this.paused && position < this.end) this.schedule();
  }
}
