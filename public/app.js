const socket = io();

const DB_NAME = 'secure-chat-db';
const DB_VERSION = 1;

const state = {
  me: null,
  activeRecipient: null,
  contacts: new Map(),
  privateKey: null,
  publicKey: null,
  pendingPlainBySentAt: new Map(),
};

const registerForm = document.getElementById('registerForm');
const usernameSelect = document.getElementById('username');
const sessionText = document.getElementById('sessionText');
const refreshContactsButton = document.getElementById('refreshContacts');
const contactCount = document.getElementById('contactCount');
const contactList = document.getElementById('contactList');
const chatTitle = document.getElementById('chatTitle');
const chatHint = document.getElementById('chatHint');
const messageList = document.getElementById('messageList');
const messageForm = document.getElementById('messageForm');
const messageInput = document.getElementById('messageInput');

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const toBase64 = (buffer) => {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
};

const fromBase64 = (base64) => {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
};

const timeLabel = (timestamp) => {
  return new Date(timestamp).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
  });
};

const appendMessage = ({ text, type = 'incoming', timestamp = Date.now() }) => {
  const wrapper = document.createElement('article');
  wrapper.className = `message ${type}`;
  wrapper.innerHTML = `<div>${text}</div><small>${timeLabel(timestamp)}</small>`;
  messageList.append(wrapper);
  messageList.scrollTop = messageList.scrollHeight;
};

const setSession = (text) => {
  sessionText.textContent = text;
};

const openDb = async () => {
  return await new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains('kv')) {
        db.createObjectStore('kv', { keyPath: 'key' });
      }
      if (!db.objectStoreNames.contains('messages')) {
        const store = db.createObjectStore('messages', {
          keyPath: 'id',
          autoIncrement: true,
        });
        store.createIndex('owner', 'owner', { unique: false });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
};

const kvGet = async (key) => {
  const db = await openDb();
  return await new Promise((resolve, reject) => {
    const tx = db.transaction('kv', 'readonly');
    const store = tx.objectStore('kv');
    const req = store.get(key);
    req.onsuccess = () => resolve(req.result?.value ?? null);
    req.onerror = () => reject(req.error);
  });
};

const kvSet = async (key, value) => {
  const db = await openDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction('kv', 'readwrite');
    const store = tx.objectStore('kv');
    store.put({ key, value });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
};

const saveMessageRecord = async (record) => {
  const db = await openDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction('messages', 'readwrite');
    tx.objectStore('messages').add(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
};

const getConversationRecords = async (owner, peer) => {
  const db = await openDb();
  return await new Promise((resolve, reject) => {
    const tx = db.transaction('messages', 'readonly');
    const store = tx.objectStore('messages');
    const req = store.getAll();
    req.onsuccess = () => {
      const rows = req.result
        .filter((row) => row.owner === owner && row.peer === peer)
        .sort((a, b) => a.timestamp - b.timestamp);
      resolve(rows);
    };
    req.onerror = () => reject(req.error);
  });
};

const generateIdentity = async () => {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  );

  const publicSpki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
  const privatePkcs8 = await crypto.subtle.exportKey(
    'pkcs8',
    keyPair.privateKey,
  );

  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    publicSpki: toBase64(publicSpki),
    privatePkcs8: toBase64(privatePkcs8),
  };
};

const importPublicKey = async (publicSpkiBase64) => {
  return await crypto.subtle.importKey(
    'spki',
    fromBase64(publicSpkiBase64),
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    },
    false,
    ['encrypt'],
  );
};

const importPrivateKey = async (privatePkcs8Base64) => {
  return await crypto.subtle.importKey(
    'pkcs8',
    fromBase64(privatePkcs8Base64),
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    },
    false,
    ['decrypt'],
  );
};

const loadOrCreateIdentity = async (username) => {
  const existing = await kvGet(`identity:${username}`);
  if (!existing) {
    const generated = await generateIdentity();
    await kvSet(`identity:${username}`, {
      publicSpki: generated.publicSpki,
      privatePkcs8: generated.privatePkcs8,
      createdAt: Date.now(),
    });
    return generated;
  }

  const publicKey = await importPublicKey(existing.publicSpki);
  const privateKey = await importPrivateKey(existing.privatePkcs8);

  return {
    publicKey,
    privateKey,
    publicSpki: existing.publicSpki,
    privatePkcs8: existing.privatePkcs8,
  };
};

const encryptPlaintext = async (plainText, recipientPublicKeyBase64) => {
  const recipientPublicKey = await importPublicKey(recipientPublicKeyBase64);

  const aesKey = await crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256,
    },
    true,
    ['encrypt', 'decrypt'],
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipherBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
    },
    aesKey,
    textEncoder.encode(plainText),
  );

  const aesRaw = await crypto.subtle.exportKey('raw', aesKey);
  const encryptedKey = await crypto.subtle.encrypt(
    {
      name: 'RSA-OAEP',
    },
    recipientPublicKey,
    aesRaw,
  );

  return {
    ciphertext: toBase64(cipherBuffer),
    envelope: {
      algorithm: 'RSA-OAEP+AES-GCM',
      encryptedKey: toBase64(encryptedKey),
      iv: toBase64(iv.buffer),
    },
  };
};

const decryptPayload = async (payload) => {
  if (!state.privateKey) {
    throw new Error('No private key in session');
  }

  const aesRaw = await crypto.subtle.decrypt(
    {
      name: 'RSA-OAEP',
    },
    state.privateKey,
    fromBase64(payload.envelope.encryptedKey),
  );

  const aesKey = await crypto.subtle.importKey(
    'raw',
    aesRaw,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    ['decrypt'],
  );

  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: new Uint8Array(fromBase64(payload.envelope.iv)),
    },
    aesKey,
    fromBase64(payload.ciphertext),
  );

  return textDecoder.decode(plainBuffer);
};

const renderContacts = () => {
  const names = [...state.contacts.keys()];
  contactCount.textContent = String(names.length);
  contactList.innerHTML = '';

  if (names.length === 0) {
    const empty = document.createElement('p');
    empty.textContent = 'No active recipients yet.';
    empty.style.color = '#4a5d53';
    contactList.append(empty);
    return;
  }

  names.forEach((name) => {
    const row = document.createElement('div');
    row.className = `contact-item${state.activeRecipient === name ? ' active' : ''}`;
    row.innerHTML = `<strong>${name}</strong><button type="button">Open</button>`;

    row.querySelector('button').addEventListener('click', () => {
      state.activeRecipient = name;
      chatTitle.textContent = `Chat with ${name}`;
      chatHint.textContent =
        'Encrypted using recipient public key. Keys stay in IndexedDB.';
      void renderConversation();
      renderContacts();
    });

    contactList.append(row);
  });
};

const renderConversation = async () => {
  messageList.innerHTML = '';

  if (!state.me || !state.activeRecipient) {
    return;
  }

  const records = await getConversationRecords(state.me, state.activeRecipient);
  if (records.length === 0) {
    appendMessage({
      text: 'No messages yet. Send one to start secure chat.',
      type: 'system',
    });
    return;
  }

  for (const row of records) {
    try {
      const plain = await decryptPayload(row.payload);
      appendMessage({
        text: plain,
        type: row.direction === 'out' ? 'outgoing' : 'incoming',
        timestamp: row.timestamp,
      });
    } catch {
      appendMessage({
        text: 'Failed to decrypt message. The payload may belong to another key.',
        type: 'error',
        timestamp: row.timestamp,
      });
    }
  }
};

const refreshContacts = () => {
  if (!state.me) {
    appendMessage({ text: 'Register first to load contacts.', type: 'system' });
    return;
  }
  socket.emit('contact');
};

registerForm.addEventListener('submit', async (event) => {
  event.preventDefault();

  const username = usernameSelect.value.trim();
  registerForm.querySelector('button').disabled = true;
  setSession(`Preparing keypair for ${username}...`);

  try {
    const identity = await loadOrCreateIdentity(username);
    state.privateKey = identity.privateKey;
    state.publicKey = identity.publicKey;

    socket.emit('user_register', {
      username,
      publicKey: identity.publicSpki,
    });
  } catch (error) {
    setSession(
      `Failed to initialize keypair: ${error instanceof Error ? error.message : 'unknown error'}`,
    );
    registerForm.querySelector('button').disabled = false;
  }
});

refreshContactsButton.addEventListener('click', () => {
  refreshContacts();
});

messageForm.addEventListener('submit', async (event) => {
  event.preventDefault();

  const text = messageInput.value.trim();
  if (!text) {
    return;
  }

  if (!state.me || !state.activeRecipient) {
    appendMessage({ text: 'Pick an active recipient first.', type: 'system' });
    return;
  }

  const recipientKeys = state.contacts.get(state.activeRecipient);
  if (!recipientKeys || recipientKeys.length === 0) {
    appendMessage({
      text: 'Recipient has no active public key.',
      type: 'error',
    });
    return;
  }

  const sentAt = Date.now();

  try {
    const outbound = await encryptPlaintext(text, recipientKeys[0]);
    const localArchivePayload = await encryptPlaintext(
      text,
      state.contacts.get(state.me)?.[0] || recipientKeys[0],
    );

    socket.emit('message', {
      to: state.activeRecipient,
      ...outbound,
      meta: {
        v: 1,
        sentAt,
      },
    });

    state.pendingPlainBySentAt.set(sentAt, text);

    await saveMessageRecord({
      owner: state.me,
      peer: state.activeRecipient,
      direction: 'out',
      payload: {
        ...localArchivePayload,
        meta: {
          v: 1,
          sentAt,
        },
      },
      timestamp: sentAt,
    });

    appendMessage({ text, type: 'outgoing', timestamp: sentAt });
    messageInput.value = '';
  } catch (error) {
    appendMessage({
      text: `Encryption failed: ${error instanceof Error ? error.message : 'unknown error'}`,
      type: 'error',
    });
  }
});

socket.on('connect', () => {
  setSession('Socket connected. Register to start secure chat.');
});

socket.on('disconnect', () => {
  setSession('Socket disconnected. Waiting for reconnect...');
});

socket.on('user_register', async (response) => {
  registerForm.querySelector('button').disabled = false;

  if (!response?.status) {
    setSession(response?.message || 'Registration failed');
    appendMessage({
      text: response?.message || 'Registration failed',
      type: 'error',
    });
    return;
  }

  state.me = response.username;
  setSession(
    `Signed in as ${state.me}. Your keypair is loaded from IndexedDB.`,
  );
  chatHint.textContent = 'Choose a contact to begin encrypted messaging.';

  await kvSet('last-user', state.me);
  refreshContacts();
});

socket.on('contact', async (list) => {
  if (!Array.isArray(list)) {
    return;
  }

  state.contacts.clear();
  for (const row of list) {
    if (!row?.username || row.username === state.me) {
      continue;
    }

    const publicKeys = Array.isArray(row.public_keys)
      ? row.public_keys
          .map((entry) => entry?.publicKey)
          .filter((value) => typeof value === 'string' && value.length > 0)
      : [];

    if (publicKeys.length > 0) {
      state.contacts.set(row.username, publicKeys);
    }
  }

  if (state.me) {
    const meIdentity = await kvGet(`identity:${state.me}`);
    if (meIdentity?.publicSpki) {
      state.contacts.set(state.me, [meIdentity.publicSpki]);
    }
    await kvSet(`contacts:${state.me}`, list);
  }

  if (!state.activeRecipient || !state.contacts.has(state.activeRecipient)) {
    const firstRecipient =
      [...state.contacts.keys()].find((name) => name !== state.me) || null;
    state.activeRecipient = firstRecipient;
    if (firstRecipient) {
      chatTitle.textContent = `Chat with ${firstRecipient}`;
    }
  }

  renderContacts();
  await renderConversation();
});

socket.on('message', async (data) => {
  if (!state.me || data?.to !== state.me || !data?.from || !data?.payload) {
    return;
  }

  console.log('received message:', data);

  const timestamp = data.payload?.meta?.sentAt || Date.now();

  await saveMessageRecord({
    owner: state.me,
    peer: data.from,
    direction: 'in',
    payload: data.payload,
    timestamp,
  });

  if (state.activeRecipient !== data.from) {
    appendMessage({
      text: `New encrypted message from ${data.from}`,
      type: 'system',
      timestamp,
    });
    return;
  }

  try {
    const plain = await decryptPayload(data.payload);
    appendMessage({
      text: plain,
      type: 'incoming',
      timestamp,
    });
  } catch {
    appendMessage({
      text: 'Unable to decrypt incoming message.',
      type: 'error',
      timestamp,
    });
  }
});

socket.on('message_sent', (payload) => {
  if (!payload?.payload?.meta?.sentAt) {
    return;
  }

  state.pendingPlainBySentAt.delete(payload.payload.meta.sentAt);
});

socket.on('message_error', (error) => {
  appendMessage({
    text: error?.message || 'Message delivery failed',
    type: 'error',
  });
});

const bootstrap = async () => {
  const lastUser = await kvGet('last-user');
  if (
    typeof lastUser === 'string' &&
    ['cuy', 'dodo', 'wowo'].includes(lastUser)
  ) {
    usernameSelect.value = lastUser;
  }

  appendMessage({
    text: 'Local keys and encrypted message archive are stored in IndexedDB.',
    type: 'system',
  });
};

void bootstrap();
