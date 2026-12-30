import React, { useState } from 'react';

const categories = ['Unknown', 'Encoding', 'Forensics', 'Network forensics', 'Steganography', 'OSINT',
  'Reverse engineering', 'Web', 'Cryptography', 'Pwn', 'Mobile', 'Multimedia', 'Multi-stage', 'Miscellaneous'];
const storageKey = 'koth.jeopardy.board.v1';
const statuses = ['Available', 'In progress', 'Solved'];

function loadBoard() {
  try {
    const rows = JSON.parse(localStorage.getItem(storageKey) || '[]');
    if (!Array.isArray(rows) || !rows.every(row => row && ['id', 'name', 'category', 'clue', 'format', 'status']
      .every(field => typeof row[field] === 'string'))) throw new Error();
    return { rows, error: '' };
  } catch {
    return { rows: [], error: 'Unable to read this device’s saved board. Close the board and check local storage.' };
  }
}

export default function JeopardyWorkspace({ onBack }) {
  const [initial] = useState(loadBoard);
  const [rows, setRows] = useState(initial.rows);
  const [error, setError] = useState(initial.error);
  function save(next) {
    try {
      localStorage.setItem(storageKey, JSON.stringify(next));
      setRows(next);
      setError('');
      return true;
    } catch {
      setError('Unable to save. Check available device storage and try again.');
      return false;
    }
  }
  function add(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = Object.fromEntries(new FormData(form));
    const name = fields.name.trim();
    if (!name) { setError('Enter a challenge name.'); return; }
    if (save([...rows, { ...fields, name, id: crypto.randomUUID(), status: 'Available' }])) form.reset();
  }
  return (
    <main style={{ padding: 32, overflowY: 'auto', height: '100vh', boxSizing: 'border-box' }}>
      <button className="btn btn-secondary" onClick={onBack}>Back to launcher</button>
      <h1>Jeopardy CTF</h1>
      <p>Solo challenge board · Saved on this device</p>
      {error && <p role="alert">{error}</p>}
      <form className="card" onSubmit={add} style={{ padding: 20 }}>
        <fieldset disabled={Boolean(initial.error)} style={{ display: 'grid', gap: 10 }}>
          <legend>Add challenge</legend>
          <label>Name <input name="name" required maxLength={160} /></label>
          <label>Category <select name="category">{categories.map(c => <option key={c}>{c}</option>)}</select></label>
          <label>Expected flag format <input name="format" placeholder="CTF{…}" maxLength={120} /></label>
          <label>Description or clue <textarea name="clue" maxLength={12000} /></label>
          <button className="btn btn-primary">Add to board</button>
        </fieldset>
      </form>
      <h2>Challenges ({rows.length})</h2>
      {rows.map(row => <article className="card" key={row.id} style={{ padding: 16, marginBottom: 8 }}>
        <h3>{row.name}</h3><p>{row.category}{row.format && ' · ' + row.format}</p>
        {row.clue && <p style={{ whiteSpace: 'pre-wrap' }}>{row.clue}</p>}
        <label>Status <select value={row.status} onChange={event => save(rows.map(item =>
          item.id === row.id ? { ...item, status: event.target.value } : item))}>
          {statuses.map(status => <option key={status}>{status}</option>)}
        </select></label>
      </article>)}
    </main>
  );
}
