import { createServer, type ServerResponse } from 'http';
import { dirname, extname, join, normalize } from 'path';
import { fileURLToPath } from 'url';
import { promises as fs } from 'fs';
import { Server } from 'socket.io';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const publicDir = join(__dirname, 'public');

const httpServer = createServer();
const io = new Server(httpServer, {
  cors: {
    origin: '*',
  },
});

type RegisteredUsername = (typeof registeredUser)[number];

type User = {
  socketId: string;
  publicKey: string;
};

type RegisterPayload = {
  username: string;
  publicKey: string;
};

type EncryptedMessagePayload = {
  to: string;
  ciphertext: string;
  envelope: {
    algorithm: 'RSA-OAEP+AES-GCM';
    encryptedKey: string;
    iv: string;
  };
  meta?: {
    v?: number;
    sentAt?: number;
  };
};

type OutboundEncryptedMessage = {
  from: RegisteredUsername;
  to: RegisteredUsername;
  payload: {
    ciphertext: string;
    envelope: {
      algorithm: 'RSA-OAEP+AES-GCM';
      encryptedKey: string;
      iv: string;
    };
    meta: {
      v: number;
      sentAt: number;
    };
  };
};

const registeredUser = ['cuy', 'dodo', 'wowo'];

const users: Map<(typeof registeredUser)[number], User[]> = new Map();

const contentTypes: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

const serveStatic = async (
  requestUrl: string | undefined,
  res: ServerResponse,
) => {
  if (requestUrl?.startsWith('/socket.io/')) {
    return;
  }

  const pathname = requestUrl?.split('?')[0] ?? '/';
  const normalizedPath =
    pathname === '/'
      ? 'index.html'
      : normalize(pathname).replace(/^([/\\])+/, '');
  const filePath = join(publicDir, normalizedPath);

  try {
    const file = await fs.readFile(filePath);
    const type = contentTypes[extname(filePath)] ?? 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type });
    res.end(file);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  }
};

httpServer.on('request', (req, res) => {
  if (res.writableEnded) {
    return;
  }

  void serveStatic(req.url, res);
});

const isRegisteredUsername = (value: string): value is RegisteredUsername => {
  return registeredUser.includes(value as RegisteredUsername);
};

const removeSocketFromUserLists = (socketId: string) => {
  users.forEach((userList, username) => {
    const index = userList.findIndex((user) => user.socketId === socketId);
    if (index !== -1) {
      userList.splice(index, 1);
      if (userList.length === 0) {
        users.delete(username);
      }
    }
  });
};

io.on('connection', (socket) => {
  socket.on('disconnect', () => {
    removeSocketFromUserLists(socket.id);
  });

  socket.on('contact', () => {
    const contactList = Array.from(users.entries()).map(
      ([username, userList]) => ({
        username,
        public_keys: userList.map((user) => ({
          publicKey: user.publicKey,
        })),
      }),
    );
    socket.emit('contact', contactList);
  });

  socket.on('user_register', (data: RegisterPayload) => {
    const { username, publicKey } = data;
    if (!isRegisteredUsername(username)) {
      socket.emit('user_register', {
        status: false,
        message: 'Username not registered',
      });
      return;
    }

    if (typeof publicKey !== 'string' || publicKey.trim().length === 0) {
      socket.emit('user_register', {
        status: false,
        message: 'Public key is required',
      });
      return;
    }

    removeSocketFromUserLists(socket.id);

    const user: User = {
      socketId: socket.id,
      publicKey,
    };

    if (!users.has(username)) {
      users.set(username, []);
    }
    users.get(username)?.push(user);
    socket.data.username = username;

    socket.emit('user_register', {
      status: true,
      message: 'Registration successful',
      username,
    });
  });

  socket.on('message', (payload: EncryptedMessagePayload) => {
    const from = socket.data.username;

    if (!isRegisteredUsername(from)) {
      socket.emit('message_error', {
        message: 'Please register before sending messages',
      });
      return;
    }

    if (!payload || typeof payload !== 'object') {
      socket.emit('message_error', {
        message: 'Invalid message payload',
      });
      return;
    }

    const { to, ciphertext, envelope } = payload;

    if (!isRegisteredUsername(to)) {
      socket.emit('message_error', { message: 'Username not registered' });
      return;
    }

    if (
      typeof ciphertext !== 'string' ||
      !envelope ||
      envelope.algorithm !== 'RSA-OAEP+AES-GCM' ||
      typeof envelope.encryptedKey !== 'string' ||
      typeof envelope.iv !== 'string'
    ) {
      socket.emit('message_error', {
        message: 'Invalid encrypted payload',
      });
      return;
    }

    const userList = users.get(to);
    if (userList) {
      const outbound: OutboundEncryptedMessage = {
        from,
        to,
        payload: {
          ciphertext,
          envelope,
          meta: {
            v: payload.meta?.v ?? 1,
            sentAt: payload.meta?.sentAt ?? Date.now(),
          },
        },
      };

      userList.forEach((user) => {
        io.to(user.socketId).emit('message', outbound);
      });

      socket.emit('message_sent', outbound);
    } else {
      socket.emit('message_error', {
        message: 'No users registered with this username',
      });
    }
  });

  socket.on('broadcast', (username: string, message: string) => {
    if (!isRegisteredUsername(username)) {
      socket.emit('message_error', { message: 'Username not registered' });
      return;
    }

    io.emit('broadcast', {
      username,
      message,
    });
  });
});

httpServer.listen(3000, () => {
  console.log('Server is running on port 3000');
});
