const el = id => document.getElementById(id);
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const format = 'AOM-private-v1';
let db, stored, incoming, key, salt, entries, selected;
let dirty = false;
let busy = false;

function message(value) { el('status').textContent = value; }

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('aom-private-thoughts', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('vault');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function readVault() {
  return new Promise((resolve, reject) => {
    const request = db.transaction('vault').objectStore('vault').get('book');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// Compare and replace inside one transaction so a second tab cannot overwrite edits.
function writeVault(next) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction('vault', 'readwrite');
    const store = tx.objectStore('vault');
    const read = store.get('book');
    let conflict = false;
    read.onsuccess = () => {
      if (read.result?.iv !== stored?.iv) {
        conflict = true;
        tx.abort();
        return;
      }
      store.put(next, 'book');
    };
    tx.oncomplete = () => { stored = next; resolve(); };
    tx.onabort = () => reject(new Error(conflict
      ? '另一个标签页已保存更改。请先导出这页的加密备份，再刷新读取最新版。'
      : '浏览器未能保存，请先导出加密备份。'));
  });
}

function base64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(binary);
}

function bytes(value) { return Uint8Array.from(atob(value), ch => ch.charCodeAt(0)); }

function validVault(data) {
  return data?.format === format && typeof data.salt === 'string' && bytes(data.salt).length === 16
    && typeof data.iv === 'string' && bytes(data.iv).length === 12
    && typeof data.ciphertext === 'string' && bytes(data.ciphertext).length >= 16;
}

async function derive(password, saltBytes) {
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {name: 'PBKDF2', salt: saltBytes, iterations: 600000, hash: 'SHA-256'}, material,
    {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']
  );
}

async function seal(content, encryptionKey, saltBytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, encryptionKey, encoder.encode(JSON.stringify(content)));
  return {format, salt: base64(saltBytes), iv: base64(iv), ciphertext: base64(new Uint8Array(ciphertext))};
}

// Older notebooks contain timestamps. Show those in the reader's local timezone.
function calendarDate(value) {
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value)) return value;
  const date = new Date(value);
  const twoDigits = number => String(number).padStart(2, '0');
  return [String(date.getFullYear()).padStart(4, '0'), twoDigits(date.getMonth() + 1), twoDigits(date.getDate())].join('-');
}

function emptyEntry() { return {date: calendarDate(new Date()), body: ''}; }

function showGate() {
  const creating = !stored && !incoming;
  el('book').hidden = true;
  el('gate').hidden = false;
  el('help').textContent = creating
    ? '为这个浏览器创建笔记本。请设置独立的长口令并记好，忘记后无法找回正文。'
    : incoming ? '输入创建备份时的口令，恢复到这个浏览器。' : '输入你的口令，打开保存在这个浏览器里的笔记。';
  el('repeat').hidden = !creating;
  el('again').required = creating;
  el('pass').minLength = creating ? 12 : 1;
  el('pass').placeholder = creating ? '至少 12 个字符，可以用一句话' : '';
  el('open').textContent = creating ? '创建笔记本' : incoming ? '解锁并恢复' : '解锁';
  el('restore').hidden = Boolean(stored);
  el('cancel-restore').hidden = !incoming;
}

function describeEntry(row, body) {
  const lines = body.trim().split(/\r?\n/);
  row.querySelector('strong').textContent = lines[0].slice(0, 48) || '未命名';
  row.querySelector('.excerpt').textContent = lines.slice(1).join(' ').trim().slice(0, 96);
}

function renderEntries() {
  const sorted = entries.map((entry, index) => ({entry, index, day: calendarDate(entry.date)}))
    .sort((a, b) => b.day.localeCompare(a.day));
  const rows = sorted.map(({entry, index, day}) => {
    const item = document.createElement('li');
    const row = document.createElement('button');
    row.type = 'button';
    row.dataset.index = String(index);
    if (index === selected) row.setAttribute('aria-current', 'true');
    const time = document.createElement('time');
    time.dateTime = day;
    time.textContent = day.replaceAll('-', '.');
    const excerpt = document.createElement('span');
    excerpt.className = 'excerpt';
    row.append(time, document.createElement('strong'), excerpt);
    describeEntry(row, entry.body);
    item.append(row);
    return item;
  });
  el('entries').replaceChildren(...rows);
}

function showEntry(index) {
  selected = index;
  el('entry-date').value = calendarDate(entries[index].date);
  el('body').value = entries[index].body;
  renderEntries();
}

async function unlock() {
  const vault = incoming || stored;
  const password = el('pass').value;
  if (!vault && password !== el('again').value) throw new Error('两次输入的口令不一致。');
  const nextSalt = vault ? bytes(vault.salt) : crypto.getRandomValues(new Uint8Array(16));
  const nextKey = await derive(password, nextSalt);
  let content;
  if (vault) {
    try {
      const plaintext = await crypto.subtle.decrypt({name: 'AES-GCM', iv: bytes(vault.iv)}, nextKey, bytes(vault.ciphertext));
      content = JSON.parse(decoder.decode(plaintext));
      if (!Array.isArray(content) || !content.length || !content.every(entry =>
        typeof entry?.body === 'string' && typeof entry.date === 'string' && Number.isFinite(Date.parse(entry.date))
      )) throw new Error();
    } catch { throw new Error('解锁失败，请检查口令和备份文件。'); }
  } else {
    content = [emptyEntry()];
  }
  if (!stored) await writeVault(incoming || await seal(content, nextKey, nextSalt));
  key = nextKey; salt = nextSalt; entries = content; selected = 0; dirty = false;
  incoming = null;
  el('access').reset(); el('backup-file').value = ''; el('restore').open = false;
  el('gate').hidden = true; el('book').hidden = false;
  showEntry(selected); message('');
}

async function save() {
  if (dirty) {
    await writeVault(await seal(entries, key, salt));
    dirty = false;
  }
  message('已加密保存在此浏览器。');
}

function forget() {
  key = salt = entries = selected = incoming = null;
  dirty = false;
  el('body').value = ''; el('entry-date').value = ''; el('entries').replaceChildren();
  el('access').reset(); el('backup-file').value = '';
  el('book').hidden = true;
}

async function perform(action) {
  if (busy) return;
  busy = true;
  const controls = [...document.querySelectorAll('input, button, textarea, select')];
  controls.forEach(control => control.disabled = true);
  try { await action(); return true; }
  catch (error) { message(error.message || '操作失败，请重试。'); }
  finally { busy = false; controls.forEach(control => control.disabled = false); }
}

el('access').onsubmit = event => { event.preventDefault(); perform(unlock); };
el('body').oninput = () => {
  entries[selected].body = el('body').value;
  describeEntry(el('entries').querySelector('[aria-current]'), entries[selected].body);
  dirty = true;
  message('有尚未保存的修改。');
};
const dateField = el('entry-date');
dateField.oninput = () => {
  if (!dateField.validity.valid || dateField.value === calendarDate(entries[selected].date)) return;
  entries[selected].date = dateField.value;
  renderEntries();
  dirty = true;
  message('有尚未保存的修改。');
};
dateField.onblur = () => {
  if (entries && !dateField.validity.valid) {
    dateField.value = calendarDate(entries[selected].date);
    message('日期需填写完整，已保留上次选好的日期。');
  }
};
el('entries').onclick = async event => {
  const row = event.target.closest('button[data-index]');
  if (!row) return;
  const opened = await perform(async () => {
    await save();
    showEntry(Number(row.dataset.index));
  });
  if (opened) el('body').focus();
};
el('new-entry').onclick = async () => {
  const opened = await perform(async () => {
    await save();
    if (entries[selected].body.trim()) {
      entries.unshift(emptyEntry());
      selected = 0;
      dirty = true;
    }
    showEntry(selected);
    message('写好后点保存。');
  });
  if (opened) el('body').focus();
};
el('save').onclick = () => perform(save);
el('lock').onclick = () => perform(async () => {
  await save(); forget(); stored = await readVault(); showGate(); message('已锁定。');
});
el('backup').onclick = () => perform(async () => {
  const backup = await seal(entries, key, salt);
  const url = URL.createObjectURL(new Blob([JSON.stringify(backup)], {type: 'application/json'}));
  const link = document.createElement('a');
  link.href = url; link.download = 'AOM-私密有感-' + new Date().toISOString().slice(0, 10) + '.json';
  link.click(); setTimeout(() => URL.revokeObjectURL(url), 10000);
  message(dirty ? '备份已包含当前修改。点保存可同时写入此浏览器。' : '已导出加密备份。恢复时需要原口令。');
});
el('backup-file').onchange = () => perform(async () => {
  const file = el('backup-file').files[0];
  incoming = null; showGate();
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    if (!validVault(parsed)) throw new Error();
    incoming = parsed;
  } catch { throw new Error('这个文件不是可读取的 AOM 加密备份。'); }
  el('access').reset(); showGate(); message('备份已选好，请输入原口令。');
});
el('cancel-restore').onclick = () => {
  incoming = null; el('backup-file').value = ''; el('access').reset(); showGate(); message('');
};
window.addEventListener('beforeunload', event => {
  if (dirty) { event.preventDefault(); event.returnValue = ''; }
});
window.addEventListener('pagehide', () => { forget(); el('gate').hidden = true; });
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });

try {
  if (!window.crypto?.subtle) throw new Error();
  db = await openDatabase();
  stored = await readVault();
  if (stored !== undefined && !validVault(stored)) throw new Error();
  showGate();
} catch {
  message('无法打开本地加密存储。请用支持本地存储的浏览器通过 HTTPS 打开本页。');
}
