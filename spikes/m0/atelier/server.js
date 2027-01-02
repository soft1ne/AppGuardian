// SYNTHETIC : application d'essai, volontairement sans tests ni CI, comme en produit un assistant de code.
const express = require('express');
const _ = require('lodash');
const marked = require('marked');
const { DatabaseSync } = require('node:sqlite');
const db = new DatabaseSync(process.env.DB_FILE || 'notes.db');
db.exec('CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, title TEXT, body TEXT)');
if (db.prepare('SELECT count(*) AS n FROM notes').get().n === 0) db.prepare('INSERT INTO notes (title, body) VALUES (?, ?)').run('Bienvenue', 'Une note en **gras**');
const app = express();
app.use(express.json());
app.use(express.static('dist'));
app.get('/api/notes', (req, res) => res.json(_.orderBy(db.prepare('SELECT * FROM notes').all(), 'id', 'desc').map((n) => ({ ...n, html: marked(n.body) }))));
app.post('/api/notes', (req, res) => {
  const title = _.trim(req.body.title);
  if (!title) return res.status(422).json({ message: 'Le titre est obligatoire' });
  db.prepare('INSERT INTO notes (title, body) VALUES (?, ?)').run(title, String(req.body.body || ''));
  res.status(201).json({});
});
app.listen(process.env.PORT || 3000);
