import React, { useState } from 'react';

export default function QuickTeamAccess({ coordinatorUrl, onConnect, onLegacy, onBack, onServer }) {
  const [mode, setMode] = useState('join');
  const [username, setUsername] = useState('');
  const [teamName, setTeamName] = useState('');
  const [code, setCode] = useState('');
  const [access, setAccess] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event) {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      let data;
      if (mode === 'host') {
        if (!window.kothDesktop?.quickHostTeam) {
          throw new Error('Open the desktop app on the coordinator PC to create a team.');
        }
        data = await window.kothDesktop.quickHostTeam({ coordinatorUrl, teamName, username });
      } else {
        const joining = mode === 'join';
        const response = await fetch(`${coordinatorUrl}/api/team/${joining ? 'redeem-invite' : 'login'}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(joining
            ? { username, invite_code: code.trim() }
            : { username, password: code.trim() }),
        });
        data = await response.json();
        if (!response.ok) throw new Error(data.message || 'Unable to connect.');
      }
      if (data.sign_in_key) setAccess(data);
      else onConnect(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="content-container" style={{ maxWidth: 580, margin: '48px auto' }}>
      <div className="card" style={{ padding: 24 }}>
        {access ? (
          <>
            <h1 className="view-title">Save your sign-in key</h1>
            <p>Keep this key private. Use it with your username to reconnect after your session expires.</p>
            <label htmlFor="personal-key">Personal sign-in key</label>
            <input id="personal-key" className="form-input" readOnly value={access.sign_in_key}
              onFocus={(event) => event.target.select()} />
            <button type="button" className="btn btn-primary" onClick={() => {
              const { sign_in_key, ...session } = access;
              onConnect(session);
            }}>Continue to team</button>
          </>
        ) : (
          <>
            <h1 className="view-title">Connect to a team</h1>
            <p><button type="button" className="btn btn-secondary" onClick={onServer}>Server</button> {coordinatorUrl}</p>
            <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
              {[['join', 'Join with invite'], ['host', 'Host team'], ['return', 'Sign in with key']].map(([id, label]) => (
                <button type="button" key={id} aria-pressed={mode === id} disabled={busy}
                  className={`btn ${mode === id ? 'btn-primary' : 'btn-secondary'}`}
                  onClick={() => { setMode(id); setCode(''); setError(''); }}>{label}</button>
              ))}
            </div>
            <form onSubmit={submit} style={{ display: 'grid', gap: 10 }}>
              <label htmlFor="quick-username">Username</label>
              <input id="quick-username" className="form-input" required minLength={3} maxLength={30}
                value={username} onChange={(event) => setUsername(event.target.value)} />
              {mode === 'host' ? (
                <>
                  <label htmlFor="quick-team-name">Team name</label>
                  <input id="quick-team-name" className="form-input" required minLength={3} maxLength={50}
                    value={teamName} onChange={(event) => setTeamName(event.target.value)} />
                  <small>Start solo and invite up to three teammates.</small>
                </>
              ) : (
                <>
                  <label htmlFor="quick-code">{mode === 'join' ? 'Invite code' : 'Personal sign-in key'}</label>
                  <input id="quick-code" className="form-input" type="password" autoComplete="off" required
                    value={code} onChange={(event) => setCode(event.target.value)} />
                </>
              )}
              {error && <p role="alert">{error}</p>}
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy ? 'Connecting…' : mode === 'host' ? 'Create team' : 'Connect'}
              </button>
            </form>
            <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={onBack}>Back</button>
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={onLegacy}>Existing password account</button>
            </div>
          </>
        )}
      </div>
    </main>
  );
}
