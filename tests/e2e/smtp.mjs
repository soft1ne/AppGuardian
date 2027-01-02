// Relais SMTP minimal pour les démonstrations : reçoit, garde en mémoire, n'envoie rien.
import { createServer } from 'node:net';

export function startRelay(address, port) {
  const messages = [];
  const server = createServer((socket) => {
    let buffer = '', body = null;
    socket.on('error', () => {});
    socket.write('220 relais SYNTHETIC\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk;
      for (let i; (i = buffer.indexOf('\r\n')) >= 0;) {
        const line = buffer.slice(0, i);
        buffer = buffer.slice(i + 2);
        if (body !== null) {
          if (line !== '.') body.push(line);
          else { messages.push(body.join('\n')); body = null; socket.write('250 reçu\r\n'); }
        } else if (/^DATA/i.test(line)) { body = []; socket.write('354 ok\r\n'); }
        else if (/^QUIT/i.test(line)) socket.end('221 fin\r\n');
        else socket.write('250 ok\r\n');
      }
    });
  });
  return new Promise((done, fail) => { server.once('error', fail); server.listen(port, address, () => done({ messages, close: () => server.close() })); });
}
